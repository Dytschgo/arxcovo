//! Real sockets and real TLS on loopback only. Handlers are stand-ins.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::{io::AsyncWriteExt, sync::Notify, task::JoinHandle};

const BUDGET: Duration = Duration::from_secs(20);

struct Dir {
    _temp: tempfile::TempDir,
    path: PathBuf,
}

impl Dir {
    fn new() -> Self {
        let temp = crate::service::application::tests::private_temp();
        let path = temp.path().join("host");
        crate::dashboard::tests::private_dir(&path);
        Self { _temp: temp, path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

struct Host {
    dir: Dir,
    listen: SocketAddr,
    stop: crate::service::Shutdown,
    task: JoinHandle<Result<()>>,
    /// The alias of every request that reached the handler.
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Host {
    async fn start() -> Self {
        Self::with(|| async { Reply::Refused }).await
    }

    async fn with<F>(work: impl Fn() -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Reply> + Send + 'static,
    {
        let dir = Dir::new();
        init(&dir.path).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let handler: Handler = Arc::new(move |alias, _| {
            log.lock().unwrap().push(alias);
            Box::pin(work())
        });
        let stop = crate::service::Shutdown::default();
        let socket = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let listen = socket.local_addr().unwrap();
        let worker = Worker::load(dir.path.clone(), stop.clone(), handler)
            .await
            .unwrap();
        Self {
            dir,
            listen,
            stop,
            task: tokio::spawn(worker.run(socket)),
            seen,
        }
    }

    /// Invites `alias` and returns the invitation file.
    fn invite(&self, alias: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let file = self
            .dir
            .file(&format!("invitation-{}", NEXT.fetch_add(1, SeqCst)));
        invite(&self.dir.path, self.listen, alias, &file).unwrap();
        file
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    async fn stopped(self) -> Result<()> {
        self.stop.cancel();
        timeout(BUDGET, self.task).await.unwrap().unwrap()
    }
}

async fn ask(controller: &Dir, alias: &str) -> Result<Reply> {
    call(&controller.path, alias, &Request::Inventory, BUDGET).await
}

async fn until(condition: impl Fn() -> bool) {
    timeout(BUDGET, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn only_private_and_loopback_addresses_are_accepted() {
    for good in [
        "127.0.0.1:1024",
        "10.0.0.1:7000",
        "172.16.0.1:7000",
        "192.168.0.1:7000",
        "100.64.0.1:7000",
        "100.127.255.254:7000",
        "[::1]:7000",
        "[fd00::1]:7000",
    ] {
        private_address(good.parse().unwrap()).unwrap();
    }
    for bad in [
        "127.0.0.1:1023",
        "127.0.0.1:0",
        "0.0.0.0:7000",
        "[::]:7000",
        "198.51.100.1:7000",
        "100.63.255.255:7000",
        "100.128.0.1:7000",
        "172.32.0.1:7000",
        "169.254.0.1:7000",
        "224.0.0.1:7000",
        "255.255.255.255:7000",
        "[2001:db8::1]:7000",
        "[fe80::1]:7000",
        "[ff02::1]:7000",
        "[::ffff:10.0.0.1]:7000",
    ] {
        assert!(private_address(bad.parse().unwrap()).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn public_and_unspecified_listeners_never_open() {
    let dir = Dir::new();
    init(&dir.path).unwrap();
    for listen in ["0.0.0.0:7000", "[::]:7000", "198.51.100.1:7000"] {
        let listen = listen.parse().unwrap();
        let handler: Handler = Arc::new(|_, _| Box::pin(async { Reply::Refused }));
        let stop = crate::service::Shutdown::default();
        assert!(
            prepare(dir.path.clone(), listen, stop, handler)
                .await
                .is_err()
        );
        assert!(invite(&dir.path, listen, "desk", &dir.file("invitation")).is_err());
    }
    assert!(!dir.file("invitation").exists());
}

#[tokio::test]
async fn a_paired_controller_calls_under_the_alias_the_worker_chose() {
    let worker = Host::start().await;
    let controller = Dir::new();
    let file = worker.invite("desk");
    connect(&controller.path, "basement", &file).await.unwrap();
    assert!(controller.file("peer-basement.json").exists());
    assert!(matches!(
        ask(&controller, "basement").await,
        Ok(Reply::Refused)
    ));
    assert!(ask(&controller, "desk").await.is_err());
    assert_eq!(worker.seen(), ["desk"]);
    worker.stopped().await.unwrap();
}

#[tokio::test]
async fn an_invitation_works_exactly_once() {
    let worker = Host::start().await;
    let (first, second) = (Dir::new(), Dir::new());
    let file = worker.invite("desk");
    let (a, b) = tokio::join!(
        connect(&first.path, "worker", &file),
        connect(&second.path, "worker", &file),
    );
    assert_ne!(a.is_ok(), b.is_ok(), "exactly one controller may pair");
    let (winner, loser) = if a.is_ok() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert!(connect(&loser.path, "worker", &file).await.is_err());
    assert!(!loser.file("peer-worker.json").exists());
    ask(winner, "worker").await.unwrap();
    assert_eq!(worker.seen(), ["desk"]);
}

#[tokio::test]
async fn an_expired_invitation_is_refused() {
    let worker = Host::start().await;
    let controller = Dir::new();
    let file = worker.dir.file("invitation");
    let issued = state::now().unwrap() - state::INVITE_LIFETIME - 1;
    state::invite(&worker.dir.path, worker.listen, "desk", &file, issued).unwrap();
    assert!(connect(&controller.path, "worker", &file).await.is_err());
    assert!(!controller.file("peer-worker.json").exists());
    assert!(worker.seen().is_empty());
}

/// The stored times refuse on their own, also when the clock was set back.
#[test]
fn stored_invitation_times_bound_its_use() {
    let dir = Dir::new();
    init(&dir.path).unwrap();
    let file = dir.file("invitation");
    let listen = "127.0.0.1:7000".parse().unwrap();
    let now = state::now().unwrap();
    state::invite(&dir.path, listen, "desk", &file, now).unwrap();
    let peer = state::invitation(&Dir::new().path, "worker", &file).unwrap();
    let id = pki::fingerprint(&peer.certificate);
    let access = |now| state::access(&dir.path, "desk", id, now).ok();
    assert_eq!(access(now + 1), Some(Access::Pair));
    assert_eq!(access(now + state::INVITE_LIFETIME + 1), None);
    assert_eq!(access(now - 60), None);
}

#[tokio::test]
async fn a_different_server_is_refused_before_any_message() {
    let (real, wrong) = (Host::start().await, Host::start().await);
    let controller = Dir::new();
    let file = real.invite("desk");
    connect(&controller.path, "worker", &file).await.unwrap();
    let mut peer = state::peer(&controller.path, "worker").unwrap();
    peer.address = wrong.listen;
    assert!(exchange::<Reply>(&peer, &Request::Inventory).await.is_err());
    // The right CA with another server name is refused too.
    peer.address = real.listen;
    peer.name = "other.arxcovo.invalid".into();
    assert!(exchange::<Reply>(&peer, &Request::Inventory).await.is_err());
    assert!(real.seen().is_empty() && wrong.seen().is_empty());
    ask(&controller, "worker").await.unwrap();
}

#[tokio::test]
async fn revocation_ends_access_and_a_new_invitation_does_not_restore_it() {
    let worker = Host::start().await;
    let (old, new) = (Dir::new(), Dir::new());
    connect(&old.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    ask(&old, "worker").await.unwrap();

    revoke(&worker.dir.path, "desk").unwrap();
    assert!(ask(&old, "worker").await.is_err());
    assert!(revoke(&worker.dir.path, "desk").is_err());

    let file = worker.invite("desk");
    assert!(ask(&old, "worker").await.is_err());
    connect(&new.path, "worker", &file).await.unwrap();
    ask(&new, "worker").await.unwrap();
    assert!(ask(&old, "worker").await.is_err());
    assert_eq!(worker.seen(), ["desk", "desk"]);
}

#[tokio::test]
async fn revocation_ends_an_outstanding_invitation() {
    let worker = Host::start().await;
    let controller = Dir::new();
    let old = worker.invite("desk");
    revoke(&worker.dir.path, "desk").unwrap();
    assert!(connect(&controller.path, "worker", &old).await.is_err());
    let new = worker.invite("desk");
    assert!(connect(&controller.path, "worker", &old).await.is_err());
    connect(&controller.path, "worker", &new).await.unwrap();
}

/// Pairing that writes its grant just after a revocation gains nothing.
#[test]
fn a_grant_written_after_revocation_is_dead() {
    let dir = Dir::new();
    init(&dir.path).unwrap();
    let listen = "127.0.0.1:7000".parse().unwrap();
    let now = state::now().unwrap();
    let authority = state::authority(&dir.path).unwrap();
    let file = dir.file("invitation");
    invite(&dir.path, listen, "desk", &file).unwrap();
    let id = pki::fingerprint(
        &state::invitation(&dir.path, "x", &file)
            .unwrap()
            .certificate,
    );
    let request = pki::request(&pki::new_key().unwrap()).unwrap();
    let certificate = state::redeem(&dir.path, &authority, "desk", id, &request, now).unwrap();
    let certificate = pki::fingerprint(&certificate);
    let access = || state::access(&dir.path, "desk", certificate, now).ok();
    assert_eq!(access(), Some(Access::Call));
    assert!(state::redeem(&dir.path, &authority, "desk", id, &request, now).is_err());

    // Put the grant back after the revocation, as a racing pairing would.
    let grant = dir.file(&format!("grant-{}.json", hex::encode(id)));
    let bytes = super::super::read_private(&grant).unwrap();
    revoke(&dir.path, "desk").unwrap();
    assert!(!grant.exists());
    super::super::write_new(&grant, &bytes).unwrap();
    assert_eq!(access(), None);
    invite(&dir.path, listen, "desk", &dir.file("second")).unwrap();
    assert_eq!(access(), None);
}

#[tokio::test]
async fn an_invitation_cannot_call_and_a_controller_cannot_pair_again() {
    let worker = Host::start().await;
    let controller = Dir::new();
    let file = worker.invite("desk");
    let invitation = state::invitation(&controller.path, "worker", &file).unwrap();
    assert!(
        exchange::<Reply>(&invitation, &Request::Inventory)
            .await
            .is_err()
    );
    // The refused call did not spend the invitation.
    connect(&controller.path, "worker", &file).await.unwrap();
    let peer = state::peer(&controller.path, "worker").unwrap();
    let pair = Pair {
        request: pki::request(&pki::new_key().unwrap()).unwrap(),
    };
    assert!(exchange::<Paired>(&peer, &pair).await.is_err());
    assert!(worker.seen().is_empty());
}

#[tokio::test]
async fn a_client_without_a_certificate_is_never_read() {
    let worker = Host::start().await;
    let peer = state::invitation(&Dir::new().path, "worker", &worker.invite("desk")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(peer.ca.clone().into()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![pki::PROTOCOL.to_vec()];
    let tcp = TcpStream::connect(worker.listen).await.unwrap();
    let result = async {
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(peer.name)?, tcp)
            .await?;
        wire::send(&mut stream, &Request::Inventory, wire::REQUEST_MAX).await?;
        wire::receive::<Reply>(&mut stream, wire::REPLY_MAX).await
    };
    assert!(timeout(BUDGET, result).await.unwrap().is_err());
    assert!(worker.seen().is_empty());
}

#[tokio::test]
async fn an_unreadable_request_is_refused_without_the_handler() {
    let worker = Host::with(|| async { panic!("the handler must not run") }).await;
    let controller = Dir::new();
    connect(&controller.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    let peer = state::peer(&controller.path, "worker").unwrap();
    let reply: Reply = exchange(&peer, &serde_json::json!({"no": "such request"}))
        .await
        .unwrap();
    assert!(matches!(reply, Reply::Refused));
    assert!(worker.seen().is_empty());
}

#[tokio::test]
async fn a_failed_handler_ends_only_its_own_call() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let worker = Host::with(move || {
        let first = count.fetch_add(1, SeqCst) == 0;
        async move {
            assert!(!first, "expected test panic");
            Reply::Refused
        }
    })
    .await;
    let controller = Dir::new();
    connect(&controller.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    assert!(ask(&controller, "worker").await.is_err());
    ask(&controller, "worker").await.unwrap();
    assert_eq!(calls.load(SeqCst), 2, "no call may be repeated");
}

#[tokio::test]
async fn busy_calls_are_refused_and_a_stop_lets_running_calls_finish() {
    let release = Arc::new(Notify::new());
    let wait = release.clone();
    let worker = Host::with(move || {
        let wait = wait.clone();
        async move {
            wait.notified().await;
            Reply::Refused
        }
    })
    .await;
    let controller = Arc::new(Dir::new());
    connect(&controller.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    let mut running = JoinSet::new();
    for _ in 0..CALLS {
        let controller = controller.clone();
        running.spawn(async move { ask(&controller, "worker").await });
    }
    until(|| worker.seen().len() == CALLS).await;
    // Answered while every place is taken, so not by the handler.
    ask(&controller, "worker").await.unwrap();
    assert_eq!(worker.seen().len(), CALLS);

    let listen = worker.listen;
    worker.stop.cancel();
    timeout(BUDGET, async {
        while TcpStream::connect(listen).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    release.notify_waiters();
    while let Some(answer) = running.join_next().await {
        answer.unwrap().unwrap();
    }
    worker.stopped().await.unwrap();
}

#[tokio::test]
async fn a_call_gives_up_at_its_budget() {
    let worker = Host::with(std::future::pending::<Reply>).await;
    let controller = Dir::new();
    connect(&controller.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    let budget = Duration::from_secs(1);
    let answer = timeout(
        BUDGET,
        call(&controller.path, "worker", &Request::Inventory, budget),
    )
    .await
    .unwrap();
    assert!(answer.is_err());
}

/// Peers that connect and say nothing hold neither a stop nor the listener.
#[tokio::test]
async fn silent_connections_do_not_delay_a_stop() {
    let worker = Host::start().await;
    let mut silent = Vec::new();
    for _ in 0..PENDING / 2 {
        silent.push(TcpStream::connect(worker.listen).await.unwrap());
    }
    let controller = Dir::new();
    connect(&controller.path, "worker", &worker.invite("desk"))
        .await
        .unwrap();
    worker.stop.cancel();
    timeout(IO_BUDGET / 2, worker.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn existing_keys_names_and_files_are_never_replaced() {
    let worker = Host::start().await;
    let ca = worker.dir.file("host-ca.json");
    let before = std::fs::read(&ca).unwrap();
    init(&worker.dir.path).unwrap();
    assert_eq!(std::fs::read(&ca).unwrap(), before);

    let file = worker.invite("desk");
    let root = &worker.dir.path;
    assert!(invite(root, worker.listen, "desk", &worker.dir.file("other")).is_err());
    assert!(!worker.dir.file("other").exists());
    // An invitation that cannot be written leaves its name free.
    assert!(invite(root, worker.listen, "tablet", &file).is_err());
    assert!(!worker.dir.file("inbound-tablet.json").exists());

    let controller = Dir::new();
    connect(&controller.path, "worker", &file).await.unwrap();
    let profile = std::fs::read(controller.file("peer-worker.json")).unwrap();
    let tablet = worker.invite("tablet");
    assert!(connect(&controller.path, "worker", &tablet).await.is_err());
    assert_eq!(
        std::fs::read(controller.file("peer-worker.json")).unwrap(),
        profile
    );
    // The name was taken, so the second invitation was not spent.
    connect(&controller.path, "again", &tablet).await.unwrap();
}

#[tokio::test]
async fn unsafe_names_reach_no_file() {
    let dir = Dir::new();
    init(&dir.path).unwrap();
    let listen = "127.0.0.1:7000".parse().unwrap();
    let file = dir.file("invitation");
    for name in ["", "..", "a/b", "a\\b", "Desk", "a:b"] {
        assert!(invite(&dir.path, listen, name, &file).is_err());
        assert!(revoke(&dir.path, name).is_err());
        assert!(connect(&dir.path, name, &file).await.is_err());
        assert!(ask(&dir, name).await.is_err());
    }
    assert!(!file.exists());
}

#[tokio::test]
async fn messages_are_bounded_single_and_strict() {
    type Json = serde_json::Value;
    async fn read(bytes: &[u8]) -> Result<Json> {
        wire::receive(&mut &bytes[..], 64).await
    }
    fn frame(body: &[u8]) -> Vec<u8> {
        let size = u32::try_from(body.len()).unwrap();
        [&size.to_be_bytes()[..], body].concat()
    }
    read(&frame(br#"{"a":1}"#)).await.unwrap();
    assert!(read(&frame(b"")).await.is_err());
    assert!(read(&frame(&[b' '; 65])).await.is_err());
    assert!(read(&frame(br#"{"a":1,"a":2}"#)).await.is_err());
    assert!(read(&frame(b"{}")[..5]).await.is_err());
    let mut twice = frame(b"{}");
    twice.write_all(&frame(b"{}")).await.unwrap();
    assert!(read(&twice).await.is_err());

    let mut sent = Vec::new();
    assert!(wire::send(&mut sent, &"x".repeat(63), 64).await.is_err());
    assert!(sent.is_empty());
    wire::send(&mut sent, &"x".repeat(62), 64).await.unwrap();
    assert_eq!(read(&sent).await.unwrap(), "x".repeat(62));
}
