//! Portable tests of the ADR 0086 PR 3 policy, handshake and supervisor, with
//! injected session, token, pipe and process seams. The worker side of each
//! fake launch runs the real `worker_session`.
use super::*;
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{DuplexStream, ReadBuf};

mod audit;
pub(crate) mod execution;
mod vm;
mod worker_vm;

// Synthetic SIDs only.
pub(crate) const OWNER: &str = "S-1-12-1-1111111111-2222222222-3333333333-4000000000";
const OTHER: &str = "S-1-5-21-100-200-300-1001";
/// A group-shaped SID that passes the config parser's shape check.
const GROUP: &str = "S-1-12-1-1555555555-1666666666-1777777777-1888888888";
const LOGON: &str = "S-1-5-5-0-123456";

pub(crate) fn owner_facts(session: u32) -> TokenFacts {
    TokenFacts {
        user: OWNER.into(),
        logon: LOGON.into(),
        authentication: 0x1_0000_0042,
        session,
        integrity_rid: MEDIUM_RID,
        elevated: false,
        elevation: Elevation::Limited,
        admin_enabled: false,
        confined: false,
        level: TokenLevel::Primary,
    }
}
fn client_facts(session: u32) -> TokenFacts {
    TokenFacts {
        level: TokenLevel::Identification,
        ..owner_facts(session)
    }
}

/// How the fake worker (or an impostor) behaves on the pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Peer {
    Worker,
    WrongNonce,
    /// Connects but never says hello.
    Silent,
    /// Never connects.
    Absent,
    /// Answers hello, then never answers a ping.
    Unresponsive,
    Executing,
}

pub(crate) struct FakePipe {
    io: DuplexStream,
    pid: Arc<AtomicU32>,
    session: u32,
    token: Result<TokenFacts, Refusal>,
    connects: bool,
}
impl AsyncRead for FakePipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl AsyncWrite for FakePipe {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
impl PeerProbe for FakePipe {
    fn client(&self) -> io::Result<(u32, u32)> {
        Ok((self.pid.load(Ordering::SeqCst), self.session))
    }
    fn client_token(&self) -> Result<TokenFacts, Refusal> {
        self.token.clone()
    }
}

/// A launch step after creation that a test makes fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The created process is not observed inside its Job.
    Contained,
    /// The suspended thread cannot be resumed.
    Resume,
}

pub(crate) struct FakeChild {
    pid: u32,
    alive: Arc<AtomicBool>,
    /// While set, the process's exit is never observed after termination.
    stuck: Arc<AtomicBool>,
    fail: Option<Step>,
    steps: Arc<Mutex<Vec<&'static str>>>,
}
impl Child for FakeChild {
    fn pid(&self) -> u32 {
        self.pid
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
    fn contained(&self) -> bool {
        self.steps.lock().unwrap().push("contained");
        self.fail != Some(Step::Contained)
    }
    fn resume(&mut self) -> io::Result<()> {
        self.steps.lock().unwrap().push("resume");
        if self.fail == Some(Step::Resume) {
            return Err(io::Error::other("resume refused"));
        }
        Ok(())
    }
    // Models terminating the Job and the process and waiting for the exit.
    fn release(&mut self) -> bool {
        self.steps.lock().unwrap().push("release");
        if self.stuck.load(Ordering::SeqCst) {
            return false;
        }
        self.alive.store(false, Ordering::SeqCst);
        true
    }
}

/// A scripted change to the live sessions at one point of a launch.
pub(crate) type Script = fn(&Fake);

/// Every seam, scripted per test.
pub(crate) struct Fake {
    pub(crate) sessions: Mutex<(Vec<Session>, u32)>,
    pub(crate) tokens: Mutex<HashMap<u32, TokenFacts>>,
    pub(crate) profile: AtomicBool,
    /// How many `create_pipe` calls report an existing name first.
    pub(crate) existing: AtomicU32,
    pub(crate) peer: Mutex<Peer>,
    /// The client token the pipe presents; `None` derives it from the session.
    pub(crate) client: Mutex<Option<TokenFacts>>,
    /// The client session the pipe reports; `None` is the launch session.
    pub(crate) client_session: Mutex<Option<u32>>,
    /// The client PID is the child's plus this (nonzero: an impostor).
    pub(crate) pid_offset: AtomicU32,
    pub(crate) launched: Mutex<Vec<(u32, [String; 5])>>,
    pub(crate) children: Mutex<Vec<Arc<AtomicBool>>>,
    pub(crate) worker_results: Mutex<Vec<tokio::task::JoinHandle<Result<(), Refusal>>>>,
    /// While set, no child confirms its exit (read at each release).
    pub(crate) stuck: Arc<AtomicBool>,
    /// A step after creation that fails for every launch.
    pub(crate) fail: Mutex<Option<Step>>,
    /// The ordered create, containment, resume and release calls.
    pub(crate) steps: Arc<Mutex<Vec<&'static str>>>,
    /// Runs once when the pipe is created, after selection and before launch.
    pub(crate) on_pipe: Mutex<Option<Script>>,
    /// Runs once when the worker connects, after the kernel facts are fixed.
    pub(crate) on_connect: Mutex<Option<Script>>,
    exchange: Arc<execution::PeerControl>,
    pending: Mutex<Option<(DuplexStream, Arc<AtomicU32>)>>,
    next_pid: AtomicU32,
}
impl Fake {
    pub(crate) fn owner_in(session: u32) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new((
                vec![Session {
                    id: session,
                    active: true,
                }],
                session,
            )),
            tokens: Mutex::new(HashMap::from([(session, owner_facts(session))])),
            profile: AtomicBool::new(true),
            existing: AtomicU32::new(0),
            peer: Mutex::new(Peer::Worker),
            client: Mutex::new(None),
            client_session: Mutex::new(None),
            pid_offset: AtomicU32::new(0),
            launched: Mutex::default(),
            children: Mutex::default(),
            worker_results: Mutex::default(),
            stuck: Arc::default(),
            fail: Mutex::new(None),
            steps: Arc::default(),
            on_pipe: Mutex::new(None),
            on_connect: Mutex::new(None),
            exchange: Arc::default(),
            pending: Mutex::new(None),
            next_pid: AtomicU32::new(4000),
        })
    }
    pub(crate) fn alive(&self) -> usize {
        self.children
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.load(Ordering::SeqCst))
            .count()
    }
    /// The worker answers shutdown as scripted, serving as the scripted
    /// execution peer (ADR 0086 PR 5).
    pub(crate) fn answer_shutdown(&self, reply: execution::ShutdownReply) {
        *self.peer.lock().unwrap() = Peer::Executing;
        *self.exchange.shutdown.lock().unwrap() = reply;
    }
    fn token_mut(&self, session: u32, edit: impl FnOnce(&mut TokenFacts)) {
        edit(self.tokens.lock().unwrap().get_mut(&session).unwrap());
    }
}
impl Platform for Fake {
    type Token = u32;
    type Child = FakeChild;
    type Pipe = FakePipe;
    fn sessions(&self) -> io::Result<(Vec<Session>, u32)> {
        Ok(self.sessions.lock().unwrap().clone())
    }
    fn session_token(&self, session: u32) -> io::Result<(u32, TokenFacts)> {
        self.tokens
            .lock()
            .unwrap()
            .get(&session)
            .cloned()
            .map(|facts| (session, facts))
            .ok_or_else(|| io::Error::other("no user token"))
    }
    fn profile_loaded(&self, owner: &str) -> bool {
        assert_eq!(owner, OWNER);
        self.profile.load(Ordering::SeqCst)
    }
    fn create_pipe(&self, name: &PipeName, logon: &str) -> io::Result<Option<FakePipe>> {
        assert!(PipeName::parse(name.as_str()).is_some());
        assert_eq!(logon, LOGON, "the DACL names the launch token's logon SID");
        let script = self.on_pipe.lock().unwrap().take();
        if let Some(script) = script {
            script(self);
        }
        if self
            .existing
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Ok(None);
        }
        let (server, client) = tokio::io::duplex(4096);
        let pid = Arc::new(AtomicU32::new(0));
        *self.pending.lock().unwrap() = Some((client, pid.clone()));
        Ok(Some(FakePipe {
            io: server,
            pid,
            session: 0,
            token: Err(Refusal::ImpersonationLevel),
            connects: *self.peer.lock().unwrap() != Peer::Absent,
        }))
    }
    fn create(&self, session: u32, name: &PipeName, nonce: &Nonce) -> io::Result<FakeChild> {
        self.steps.lock().unwrap().push("create");
        let pid = self.next_pid.fetch_add(4, Ordering::SeqCst);
        self.launched
            .lock()
            .unwrap()
            .push((session, worker_args(name, nonce)));
        let (mut client, observed) = self.pending.lock().unwrap().take().unwrap();
        observed.store(
            pid + self.pid_offset.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        let peer = *self.peer.lock().unwrap();
        let offered = match peer {
            Peer::WrongNonce => Nonce::random()?,
            _ => Nonce::parse(&nonce.to_hex()).unwrap(),
        };
        let idle = Duration::from_secs(5);
        let exchange = self.exchange.clone();
        self.worker_results
            .lock()
            .unwrap()
            .push(tokio::spawn(async move {
                match peer {
                    Peer::Silent | Peer::Absent => {
                        tokio::time::sleep(idle).await;
                        drop(client);
                        Ok(())
                    }
                    Peer::Unresponsive => {
                        write_frame(
                            &mut client,
                            &ToService::Hello {
                                nonce: offered.to_hex(),
                            },
                        )
                        .await
                        .unwrap();
                        let _: ToWorker = read_frame(&mut client).await.unwrap();
                        tokio::time::sleep(idle).await;
                        Ok(())
                    }
                    Peer::Worker | Peer::WrongNonce => {
                        worker_session(&mut client, &offered, idle).await
                    }
                    Peer::Executing => exchange.run(&mut client, &offered).await,
                }
            }));
        let alive = Arc::new(AtomicBool::new(true));
        self.children.lock().unwrap().push(alive.clone());
        Ok(FakeChild {
            pid,
            alive,
            stuck: self.stuck.clone(),
            fail: *self.fail.lock().unwrap(),
            steps: self.steps.clone(),
        })
    }
    fn connect(&self, pipe: &mut FakePipe) -> impl Future<Output = io::Result<()>> + Send {
        // The kernel facts are fixed once a client has connected.
        let session = self.launched.lock().unwrap().last().unwrap().0;
        pipe.session = self.client_session.lock().unwrap().unwrap_or(session);
        pipe.token = Ok(self
            .client
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| TokenFacts {
                level: TokenLevel::Identification,
                ..self.tokens.lock().unwrap()[&session].clone()
            }));
        // The worker already holds the launch generation; the live one moves.
        let script = self.on_connect.lock().unwrap().take();
        if let Some(script) = script {
            script(self);
        }
        let connects = pipe.connects;
        async move {
            if !connects {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }
}

pub(crate) fn fast() -> Timing {
    Timing {
        connect: Duration::from_millis(200),
        hello: Duration::from_millis(500),
        heartbeat: Duration::from_millis(20),
        reply: Duration::from_millis(300),
        shutdown: Duration::from_millis(500),
        backoff_min: Duration::from_millis(10),
        backoff_max: Duration::from_millis(40),
        release: Duration::from_millis(300),
    }
}
fn broker(fake: &Arc<Fake>, owner: &str) -> Broker<Fake> {
    Broker::new(fake.clone(), owner.into(), fast()).0
}
async fn refused(fake: &Arc<Fake>) -> Refusal {
    broker(fake, OWNER).launch().await.err().expect("refused")
}

#[test]
fn startup_arguments_and_names_are_exact() {
    let name = PipeName::random().unwrap();
    let nonce = Nonce::random().unwrap();
    assert!(name.as_str().starts_with(PIPE_PREFIX));
    assert_eq!(name.as_str().len(), PIPE_PREFIX.len() + 32);
    assert_ne!(
        name,
        PipeName::random().unwrap(),
        "128 random bits per launch"
    );
    let args = worker_args(&name, &nonce);
    let os: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (parsed, again) = parse_worker_args(&os).unwrap();
    assert_eq!(parsed, name);
    assert!(again.matches(&nonce.to_hex()));
    for bad in [
        &os[..4],
        &[os.clone(), vec!["--extra".into()]].concat()[..],
        &[
            os[0].clone(),
            "--nonce".into(),
            os[4].clone(),
            "--pipe".into(),
            os[2].clone(),
        ],
    ] {
        assert!(parse_worker_args(bad).is_none());
    }
    for bad in [
        r"\\.\pipe\arxcovo-owner-",
        r"\\.\pipe\arxcovo-owner-0123456789ABCDEF0123456789abcdef",
        r"\\server\pipe\arxcovo-owner-0123456789abcdef0123456789abcdef",
        r"\\.\pipe\arxcovo-arxd",
    ] {
        assert!(PipeName::parse(bad).is_none(), "{bad}");
    }
    assert!(Nonce::parse(&"A".repeat(64)).is_none(), "lowercase only");
    assert!(Nonce::parse(&"a".repeat(62)).is_none());
    assert!(!nonce.matches(&Nonce::random().unwrap().to_hex()));
    assert!(!nonce.matches("not hex"));
    assert_eq!(format!("{nonce:?}"), "Nonce(..)", "never printed");
}

#[tokio::test]
async fn frames_are_bounded_and_strict() {
    let (mut a, mut b) = tokio::io::duplex(8192);
    write_frame(&mut a, &ToWorker::Ping { seq: 7 })
        .await
        .unwrap();
    assert_eq!(
        read_frame::<ToWorker>(&mut b).await.unwrap(),
        ToWorker::Ping { seq: 7 }
    );
    for body in [
        br#"{"ping":{"seq":1,"extra":true}}"#.as_slice(),
        br#"{"exec":{"command":"whoami"}}"#,
        br#"{"ping":{"seq":1}} trailing"#,
        br#""hello_ok" "#.as_slice(),
    ] {
        let mut frame = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        let (mut a, mut b) = tokio::io::duplex(8192);
        a.write_all(&frame).await.unwrap();
        let parsed = read_frame::<ToWorker>(&mut b).await;
        // Trailing whitespace is valid JSON; everything else here refuses.
        assert_eq!(parsed.is_ok(), body.ends_with(b"\" "), "{body:?}");
    }
    for length in [0, u32::try_from(MAX_FRAME).unwrap() + 1, u32::MAX] {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&length.to_le_bytes()).await.unwrap();
        assert!(read_frame::<ToWorker>(&mut b).await.is_err());
    }
    let oversized = ToService::Hello {
        nonce: "a".repeat(MAX_FRAME),
    };
    assert!(write_frame(&mut a, &oversized).await.is_err());
}

type Edit = fn(&mut TokenFacts);

#[test]
fn session_token_policy_accepts_filtered_and_default_tokens() {
    let ok = owner_facts(3);
    let generation = check_session_token(&ok, OWNER, 3).unwrap();
    assert_eq!(generation.session, 3);
    assert_eq!(generation.logon, LOGON);
    // A UAC admin's filtered token and a standard user's default token pass.
    for elevation in [Elevation::Limited, Elevation::Default] {
        let facts = TokenFacts {
            elevation,
            ..ok.clone()
        };
        assert!(check_session_token(&facts, OWNER, 3).is_ok());
    }
}

#[test]
fn session_token_policy_refuses_each_unqualified_token() {
    let refused = |edit: Edit, owner: &str, session: u32| {
        let mut facts = owner_facts(3);
        edit(&mut facts);
        check_session_token(&facts, owner, session).err()
    };
    // A group-shaped owner SID passes the parser but is never a TokenUser.
    assert_eq!(refused(|_| {}, GROUP, 3), Some(Refusal::OwnerMismatch));
    let system: Edit = |t| t.user = "S-1-5-18".into();
    assert_eq!(refused(system, "S-1-5-18", 3), Some(Refusal::OwnerMismatch));
    let console: Edit = |t| t.session = 0;
    assert_eq!(refused(console, OWNER, 0), Some(Refusal::SessionMismatch));
    let cases: [(Edit, Refusal); 10] = [
        (|t| t.user = OTHER.into(), Refusal::OwnerMismatch),
        (|t| t.session = 4, Refusal::SessionMismatch),
        (|t| t.integrity_rid = 0x3000, Refusal::IntegrityNotMedium),
        (|t| t.integrity_rid = 0x1000, Refusal::IntegrityNotMedium),
        (|t| t.elevated = true, Refusal::Elevated),
        (|t| t.elevation = Elevation::Full, Refusal::Elevated),
        // UAC off: a default token with Administrators enabled.
        (
            |t| {
                t.elevation = Elevation::Default;
                t.admin_enabled = true;
            },
            Refusal::Elevated,
        ),
        (|t| t.confined = true, Refusal::Restricted),
        (
            |t| t.level = TokenLevel::Impersonation,
            Refusal::ImpersonationLevel,
        ),
        (
            |t| t.level = TokenLevel::Identification,
            Refusal::ImpersonationLevel,
        ),
    ];
    for (edit, reason) in cases {
        assert_eq!(refused(edit, OWNER, 3), Some(reason));
    }
}

#[test]
fn client_token_policy_requires_identification_and_the_launch_generation() {
    let launch = check_session_token(&owner_facts(3), OWNER, 3).unwrap();
    assert_eq!(check_client_token(&client_facts(3), OWNER, &launch), Ok(()));
    let cases: [(Edit, Refusal); 11] = [
        (
            |t| t.level = TokenLevel::Primary,
            Refusal::ImpersonationLevel,
        ),
        (
            |t| t.level = TokenLevel::Impersonation,
            Refusal::ImpersonationLevel,
        ),
        (
            |t| t.level = TokenLevel::Delegation,
            Refusal::ImpersonationLevel,
        ),
        (
            |t| t.level = TokenLevel::Anonymous,
            Refusal::ImpersonationLevel,
        ),
        (|t| t.user = OTHER.into(), Refusal::OwnerMismatch),
        (|t| t.session = 5, Refusal::SessionMismatch),
        (|t| t.authentication = 7, Refusal::StaleGeneration),
        (
            |t| t.logon = "S-1-5-5-0-999".into(),
            Refusal::StaleGeneration,
        ),
        (|t| t.integrity_rid = 0x3000, Refusal::IntegrityNotMedium),
        (|t| t.elevated = true, Refusal::Elevated),
        (|t| t.confined = true, Refusal::Restricted),
    ];
    for (edit, reason) in cases {
        let mut facts = client_facts(3);
        edit(&mut facts);
        assert_eq!(check_client_token(&facts, OWNER, &launch), Err(reason));
    }
}

#[tokio::test]
async fn verified_worker_answers_ping_and_drains_on_shutdown() {
    let fake = Fake::owner_in(2);
    let mut broker = broker(&fake, OWNER);
    let mut worker = broker.launch().await.expect("verified");
    assert_eq!(worker.generation.session, 2);
    let (session, args) = fake.launched.lock().unwrap()[0].clone();
    assert_eq!(session, 2, "launched with that session's token");
    assert_eq!(&args[..2], ["owner-worker", "--pipe"]);
    assert_eq!(worker.pid(), 4000);
    let running = Shutdown::default();
    for seq in [1, 2] {
        assert_eq!(
            broker.ping(&mut worker, seq, &running).await,
            Ok(Heartbeat::Answered)
        );
    }
    assert_eq!(fake.alive(), 1);
    assert_eq!(
        broker.shutdown(worker, None).await,
        Some(super::vm::Teardown::Clean),
        "shutdown acknowledged: no VM hosted"
    );
    assert_eq!(fake.alive(), 0, "the Job is closed after shutdown");
    let result = fake.worker_results.lock().unwrap().pop().unwrap();
    assert_eq!(result.await.unwrap(), Ok(()), "the worker exited cleanly");
}

#[tokio::test]
async fn wrong_owner_or_group_sid_never_gets_a_worker() {
    // The only active session belongs to another user.
    let fake = Fake::owner_in(2);
    fake.token_mut(2, |t| t.user = OTHER.into());
    assert_eq!(refused(&fake).await, Refusal::OwnerSessionAbsent);
    // A group-shaped owner that the owner's token holds as a group: TokenUser
    // is the user, so no session is ever the "owner's".
    let fake = Fake::owner_in(2);
    assert!(super::super::config::owner_sid_valid(GROUP));
    assert_eq!(
        broker(&fake, GROUP).launch().await.err(),
        Some(Refusal::OwnerSessionAbsent)
    );
    assert!(fake.launched.lock().unwrap().is_empty(), "nothing launched");
}

#[tokio::test]
async fn unqualified_owner_session_tokens_report_their_policy_refusal() {
    let edits: [(Edit, Refusal); 4] = [
        (|t| t.elevated = true, Refusal::Elevated),
        (|t| t.elevation = Elevation::Full, Refusal::Elevated),
        (|t| t.integrity_rid = 0x3000, Refusal::IntegrityNotMedium),
        (|t| t.confined = true, Refusal::Restricted),
    ];
    for (edit, reason) in edits {
        let fake = Fake::owner_in(2);
        fake.token_mut(2, edit);
        assert_eq!(refused(&fake).await, reason);
        assert!(fake.launched.lock().unwrap().is_empty());
    }
    let fake = Fake::owner_in(2);
    fake.profile.store(false, Ordering::SeqCst);
    assert_eq!(refused(&fake).await, Refusal::ProfileUnavailable);
}

#[tokio::test]
async fn stale_or_absent_sessions_are_refused() {
    let fake = Fake::owner_in(2);
    fake.sessions.lock().unwrap().0[0].active = false;
    assert_eq!(
        refused(&fake).await,
        Refusal::OwnerSessionAbsent,
        "disconnected"
    );
    let fake = Fake::owner_in(2);
    fake.tokens.lock().unwrap().clear();
    assert_eq!(
        refused(&fake).await,
        Refusal::OwnerSessionAbsent,
        "no token"
    );
    let fake = Fake::owner_in(0);
    assert_eq!(
        refused(&fake).await,
        Refusal::OwnerSessionAbsent,
        "session 0"
    );
}

#[tokio::test]
async fn session_selection_prefers_the_console_then_the_lowest_id() {
    let fake = Fake::owner_in(5);
    {
        let mut sessions = fake.sessions.lock().unwrap();
        sessions.0 = [7, 5, 3, 9].map(|id| Session { id, active: true }).to_vec();
        sessions.1 = 9;
    }
    let mut tokens = fake.tokens.lock().unwrap();
    tokens.insert(7, owner_facts(7));
    tokens.insert(3, owner_facts(3));
    tokens.insert(
        9,
        TokenFacts {
            user: OTHER.into(),
            ..owner_facts(9)
        },
    );
    drop(tokens);
    // Console 9 belongs to another user: the lowest owner session wins.
    let broker = broker(&fake, OWNER);
    assert_eq!(broker.select().unwrap().1.session, 3);
    fake.sessions.lock().unwrap().1 = 7;
    assert_eq!(broker.select().unwrap().1.session, 7, "owner console first");
}

#[tokio::test]
async fn kernel_peer_and_nonce_refusals_kill_the_launch() {
    type Script = fn(&Fake);
    let cases: [(Script, Refusal); 7] = [
        (
            |f| f.pid_offset.store(1, Ordering::SeqCst),
            Refusal::WrongPeer,
        ),
        (
            |f| *f.peer.lock().unwrap() = Peer::WrongNonce,
            Refusal::NonceMismatch,
        ),
        // A remote or other-logon client: another session and logon.
        (
            |f| *f.client_session.lock().unwrap() = Some(0),
            Refusal::SessionMismatch,
        ),
        (
            |f| {
                *f.client.lock().unwrap() = Some(TokenFacts {
                    authentication: 0x99,
                    logon: "S-1-5-5-0-777".into(),
                    ..client_facts(2)
                });
            },
            Refusal::StaleGeneration,
        ),
        (
            |f| {
                *f.client.lock().unwrap() = Some(TokenFacts {
                    level: TokenLevel::Impersonation,
                    ..client_facts(2)
                });
            },
            Refusal::ImpersonationLevel,
        ),
        (
            |f| *f.peer.lock().unwrap() = Peer::Silent,
            Refusal::Protocol,
        ),
        (
            |f| *f.peer.lock().unwrap() = Peer::Absent,
            Refusal::Protocol,
        ),
    ];
    for (script, reason) in cases {
        let fake = Fake::owner_in(2);
        script(&fake);
        assert_eq!(refused(&fake).await, reason);
        assert_eq!(fake.launched.lock().unwrap().len(), 1, "it was launched");
        assert_eq!(fake.alive(), 0, "{reason:?}: the refused launch is killed");
    }
}

#[tokio::test]
async fn a_consumed_nonce_refuses_any_second_hello() {
    let (mut server, mut client) = tokio::io::duplex(4096);
    let pid = Arc::new(AtomicU32::new(10));
    let launch = LaunchRecord {
        pid: 10,
        generation: check_session_token(&owner_facts(2), OWNER, 2).unwrap(),
    };
    let nonce = Nonce::random().unwrap();
    let replay = nonce.to_hex();
    let mut slot = Some(nonce);
    let mut pipe = FakePipe {
        io: server,
        pid: pid.clone(),
        session: 2,
        token: Ok(client_facts(2)),
        connects: true,
    };
    write_frame(
        &mut client,
        &ToService::Hello {
            nonce: replay.clone(),
        },
    )
    .await
    .unwrap();
    accept_hello(&mut pipe, OWNER, &launch, &mut slot)
        .await
        .unwrap();
    assert_eq!(
        read_frame::<ToWorker>(&mut client).await.unwrap(),
        ToWorker::HelloOk
    );
    write_frame(&mut client, &ToService::Hello { nonce: replay })
        .await
        .unwrap();
    assert_eq!(
        accept_hello(&mut pipe, OWNER, &launch, &mut slot).await,
        Err(Refusal::NonceReplayed)
    );
    // An attempt that fails a kernel check still burns the nonce.
    (server, client) = tokio::io::duplex(4096);
    drop(client);
    let mut slot = Some(Nonce::random().unwrap());
    let mut pipe = FakePipe {
        io: server,
        pid,
        session: 2,
        token: Ok(client_facts(2)),
        connects: true,
    };
    pipe.pid.store(11, Ordering::SeqCst);
    assert_eq!(
        accept_hello(&mut pipe, OWNER, &launch, &mut slot).await,
        Err(Refusal::WrongPeer)
    );
    assert!(slot.is_none());
}

#[tokio::test]
async fn an_existing_pipe_name_is_never_reused() {
    let fake = Fake::owner_in(2);
    fake.existing.store(3, Ordering::SeqCst);
    assert!(broker(&fake, OWNER).launch().await.is_ok(), "a fresh name");
    let fake = Fake::owner_in(2);
    fake.existing.store(4, Ordering::SeqCst);
    assert_eq!(refused(&fake).await, Refusal::PipeExists);
    assert!(fake.launched.lock().unwrap().is_empty(), "nothing launched");
}

async fn state_becomes(
    state: &mut watch::Receiver<WorkerState>,
    want: impl Fn(&WorkerState) -> bool,
) -> WorkerState {
    tokio::time::timeout(Duration::from_secs(10), state.wait_for(want))
        .await
        .expect("state reached")
        .unwrap()
        .clone()
}

#[tokio::test]
async fn logoff_and_new_logon_generation_kill_the_worker_and_relaunch() {
    let fake = Fake::owner_in(2);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    let ready = |s: &WorkerState| matches!(s, WorkerState::Ready { .. });
    let first = state_becomes(&mut state, ready).await;
    assert!(matches!(
        first,
        WorkerState::Ready {
            session: 2,
            launch: 1,
            ..
        }
    ));
    // A new logon in the same session ID: a new AuthenticationId.
    fake.token_mut(2, |t| t.authentication += 1);
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::StaleGeneration)
    })
    .await;
    let second = state_becomes(&mut state, ready).await;
    assert!(
        matches!(second, WorkerState::Ready { launch: 2, .. }),
        "{second:?}"
    );
    assert_eq!(fake.alive(), 1, "the stale worker was killed");
    // Logoff: the session disappears.
    fake.sessions.lock().unwrap().0.clear();
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::OwnerSessionAbsent)
    })
    .await;
    assert_eq!(fake.alive(), 0, "logoff kills the worker via its Job");
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
}

#[tokio::test]
async fn unresponsive_worker_is_killed_and_restarts_back_off() {
    let fake = Fake::owner_in(2);
    *fake.peer.lock().unwrap() = Peer::Unresponsive;
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::WorkerExited)
    })
    .await;
    *fake.peer.lock().unwrap() = Peer::WrongNonce;
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::NonceMismatch)
    })
    .await;
    *fake.peer.lock().unwrap() = Peer::Worker;
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    assert_eq!(fake.alive(), 1, "only the verified worker lives");
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
    assert_eq!(fake.alive(), 0);
    assert_eq!(
        *state.borrow(),
        WorkerState::Absent(Refusal::OwnerSessionAbsent)
    );
}

#[tokio::test]
async fn drain_sends_shutdown_before_closing_the_job() {
    let fake = Fake::owner_in(2);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    assert!(matches!(supervisor.state(), WorkerState::Ready { .. }));
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
    assert_eq!(fake.alive(), 0);
    let result = fake.worker_results.lock().unwrap().pop().unwrap();
    assert_eq!(result.await.unwrap(), Ok(()), "the worker saw shutdown");
}

const STARTUP_CHANGES: [(Script, Refusal); 3] = [
    // A new logon in the same session ID: a new AuthenticationId.
    (
        |f| f.token_mut(2, |t| t.authentication += 1),
        Refusal::StaleGeneration,
    ),
    // Disconnect: the session is no longer active.
    (
        |f| f.sessions.lock().unwrap().0[0].active = false,
        Refusal::OwnerSessionAbsent,
    ),
    // Logoff: no user token for the session.
    (
        |f| {
            f.tokens.lock().unwrap().clear();
        },
        Refusal::OwnerSessionAbsent,
    ),
];

#[tokio::test]
async fn a_session_change_before_launch_starts_no_worker() {
    for (script, reason) in STARTUP_CHANGES {
        let fake = Fake::owner_in(2);
        *fake.on_pipe.lock().unwrap() = Some(script);
        let mut broker = broker(&fake, OWNER);
        assert_eq!(broker.launch().await.err(), Some(reason));
        assert!(fake.launched.lock().unwrap().is_empty(), "{reason:?}");
        assert_eq!(broker.custody.held(), 0);
    }
}

#[tokio::test]
async fn a_session_change_during_the_handshake_refuses_and_kills_the_worker() {
    for (script, reason) in STARTUP_CHANGES {
        let fake = Fake::owner_in(2);
        *fake.on_connect.lock().unwrap() = Some(script);
        let mut broker = broker(&fake, OWNER);
        // The old logon's worker passes every handshake check, then the live
        // recheck before readiness refuses it.
        assert_eq!(broker.launch().await.err(), Some(reason));
        assert_eq!(fake.launched.lock().unwrap().len(), 1, "it was launched");
        assert_eq!(fake.alive(), 0, "{reason:?}: its Job was closed");
        assert_eq!(broker.custody.held(), 0, "its exit was confirmed");
    }
}

#[tokio::test]
async fn the_supervisor_never_publishes_a_worker_of_an_ended_logon() {
    let fake = Fake::owner_in(2);
    *fake.on_connect.lock().unwrap() = Some(STARTUP_CHANGES[0].0);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    let ready = state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    assert!(
        matches!(ready, WorkerState::Ready { launch: 2, .. }),
        "the first launch was refused before Ready: {ready:?}"
    );
    assert_eq!(fake.alive(), 1, "only the live logon's worker runs");
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
}

#[tokio::test]
async fn stop_during_a_pending_heartbeat_drains_within_the_bound() {
    let fake = Fake::owner_in(2);
    *fake.peer.lock().unwrap() = Peer::Unresponsive;
    let timing = Timing {
        reply: Duration::from_secs(30),
        ..fast()
    };
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), timing);
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    // The first ping is now waiting on a worker that never answers.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = tokio::time::Instant::now();
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
    assert!(started.elapsed() < Duration::from_secs(2), "not the bound");
    assert_eq!(fake.alive(), 0);
}

#[tokio::test]
async fn stop_during_the_handshake_releases_the_launch() {
    let fake = Fake::owner_in(2);
    *fake.peer.lock().unwrap() = Peer::Silent;
    let timing = Timing {
        hello: Duration::from_secs(30),
        ..fast()
    };
    let (broker, state) = Broker::new(fake.clone(), OWNER.into(), timing);
    let supervisor = Supervisor::spawn(broker, state);
    while fake.alive() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
    assert_eq!(fake.alive(), 0, "the half-launched worker was released");
}

#[tokio::test]
async fn a_drain_past_its_bound_aborts_and_confirms_the_release() {
    let fake = Fake::owner_in(2);
    *fake.peer.lock().unwrap() = Peer::Unresponsive;
    let timing = Timing {
        reply: Duration::from_secs(30),
        shutdown: Duration::from_secs(30),
        ..fast()
    };
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), timing);
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    // The shutdown exchange outlasts the bound: the task is aborted.
    assert_eq!(
        supervisor.drain(Duration::from_millis(200)).await,
        Drain::Forced
    );
    assert_eq!(fake.alive(), 0, "the abort released the worker's Job");
}

#[tokio::test]
async fn an_unconfirmed_worker_exit_fails_the_drain() {
    let fake = Fake::owner_in(2);
    fake.stuck.store(true, Ordering::SeqCst);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    assert_eq!(
        supervisor.drain(Duration::from_secs(2)).await,
        Drain::Unconfirmed
    );
    assert_eq!(fake.alive(), 1);
}

#[tokio::test]
async fn custody_starts_at_creation_before_containment_and_resume() {
    let fake = Fake::owner_in(2);
    let mut broker = broker(&fake, OWNER);
    let worker = broker.launch().await.expect("verified");
    assert_eq!(
        *fake.steps.lock().unwrap(),
        ["create", "contained", "resume"]
    );
    assert_eq!(broker.custody.held(), 1);
    drop(worker);
    assert_eq!(broker.custody.held(), 0);
    assert_eq!(fake.steps.lock().unwrap().last(), Some(&"release"));
}

#[tokio::test]
async fn a_failure_after_creation_keeps_custody_until_the_exit_is_confirmed() {
    for step in [Step::Contained, Step::Resume] {
        for stuck in [false, true] {
            let fake = Fake::owner_in(2);
            *fake.fail.lock().unwrap() = Some(step);
            fake.stuck.store(stuck, Ordering::SeqCst);
            let mut broker = broker(&fake, OWNER);
            assert_eq!(broker.launch().await.err(), Some(Refusal::LaunchFailed));
            let expected: &[&str] = match step {
                // A non-member is never resumed.
                Step::Contained => &["create", "contained", "release"],
                Step::Resume => &["create", "contained", "resume", "release"],
            };
            assert_eq!(*fake.steps.lock().unwrap(), expected, "{step:?}");
            let held = usize::from(stuck);
            assert_eq!(broker.custody.held(), held, "{step:?} stuck={stuck}");
            assert_eq!(fake.alive(), held, "{step:?} stuck={stuck}");
            if stuck {
                // One worker at most: nothing else is created meanwhile.
                assert_eq!(
                    broker.launch().await.err(),
                    Some(Refusal::CustodyUnconfirmed)
                );
                assert_eq!(fake.launched.lock().unwrap().len(), 1);
                // The retained handle confirms a later exit.
                fake.stuck.store(false, Ordering::SeqCst);
                assert_eq!(broker.custody.retry(), 0);
                assert_eq!(fake.alive(), 0);
            }
        }
    }
}

#[tokio::test]
async fn a_post_creation_failure_drains_clean_only_once_the_exit_is_confirmed() {
    for step in [Step::Contained, Step::Resume] {
        for stuck in [false, true] {
            let fake = Fake::owner_in(2);
            *fake.fail.lock().unwrap() = Some(step);
            fake.stuck.store(stuck, Ordering::SeqCst);
            let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
            let supervisor = Supervisor::spawn(broker, state.clone());
            let drained = if stuck {
                state_becomes(&mut state, |s| {
                    *s == WorkerState::Absent(Refusal::CustodyUnconfirmed)
                })
                .await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(fake.launched.lock().unwrap().len(), 1, "{step:?}");
                Drain::Unconfirmed
            } else {
                // Every refused launch was released: the supervisor retries.
                while fake.launched.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Drain::Clean
            };
            assert_eq!(
                supervisor.drain(Duration::from_secs(2)).await,
                drained,
                "{step:?} stuck={stuck}"
            );
            assert_eq!(fake.alive(), usize::from(stuck));
        }
    }
}

#[tokio::test]
async fn a_lost_worker_with_an_unconfirmed_exit_blocks_any_relaunch_until_confirmed() {
    let fake = Fake::owner_in(2);
    let timing = Timing {
        release: Duration::from_secs(30),
        ..fast()
    };
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), timing);
    let supervisor = Supervisor::spawn(broker, state.clone());
    let ready = |s: &WorkerState| matches!(s, WorkerState::Ready { .. });
    state_becomes(&mut state, ready).await;
    // The verified worker is lost while the service continues, and its exit
    // cannot be confirmed.
    fake.stuck.store(true, Ordering::SeqCst);
    fake.token_mut(2, |t| t.authentication += 1);
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::StaleGeneration)
    })
    .await;
    // Many heartbeat and backoff periods pass: no second worker is created.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.launched.lock().unwrap().len(), 1, "one worker at most");
    assert_eq!(supervisor.custody.held(), 1);
    assert_eq!(fake.alive(), 1);
    // Once the retained handle confirms the exit, the next launch starts.
    fake.stuck.store(false, Ordering::SeqCst);
    let second = state_becomes(&mut state, ready).await;
    assert!(
        matches!(second, WorkerState::Ready { launch: 2, .. }),
        "{second:?}"
    );
    assert_eq!(fake.alive(), 1, "only the second worker lives");
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
}

#[tokio::test]
async fn a_release_that_stays_unconfirmed_stops_launching() {
    let fake = Fake::owner_in(2);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    fake.stuck.store(true, Ordering::SeqCst);
    fake.token_mut(2, |t| t.authentication += 1);
    state_becomes(&mut state, |s| {
        *s == WorkerState::Absent(Refusal::CustodyUnconfirmed)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.launched.lock().unwrap().len(), 1, "launching stopped");
    assert_eq!(
        *state.borrow(),
        WorkerState::Absent(Refusal::CustodyUnconfirmed)
    );
    assert_eq!(
        supervisor.drain(Duration::from_secs(2)).await,
        Drain::Unconfirmed
    );
    assert_eq!(fake.alive(), 1);
}

#[tokio::test]
async fn session_change_prompts_live_rechecks_with_and_without_a_worker() {
    let fake = Fake::owner_in(2);
    let mut timing = fast();
    timing.heartbeat = Duration::from_secs(60);
    let (broker, mut state) = Broker::new(fake.clone(), OWNER.into(), timing);
    let hints = Arc::new(tokio::sync::Notify::new());
    let supervisor = Supervisor::spawn_with_session_changes(broker, state.clone(), hints.clone());
    let ready = |s: &WorkerState| matches!(s, WorkerState::Ready { .. });
    let first = state_becomes(&mut state, ready).await;
    let sessions = std::mem::take(&mut fake.sessions.lock().unwrap().0);
    hints.notify_one();
    tokio::time::timeout(
        Duration::from_secs(2),
        state.wait_for(|s| *s == WorkerState::Absent(Refusal::OwnerSessionAbsent)),
    )
    .await
    .unwrap()
    .unwrap();
    // The hint carries no state. Restoring the live session is what makes the
    // next check eligible to launch, well ahead of the one-minute poll.
    assert!(matches!(first, WorkerState::Ready { launch: 1, .. }));
    fake.sessions.lock().unwrap().0 = sessions;
    hints.notify_one();
    assert!(matches!(
        state_becomes(&mut state, ready).await,
        WorkerState::Ready { launch: 2, .. }
    ));
    assert_eq!(fake.alive(), 1);
    assert_eq!(supervisor.drain(Duration::from_secs(2)).await, Drain::Clean);
}
