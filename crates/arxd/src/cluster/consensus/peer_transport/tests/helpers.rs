use super::super::{Members, StoredVote, id, vote};
use super::*;
use crate::cluster::{
    enrollment::{Command, FoundMembers, KeyDigest, NodeId, Outcome},
    pki::{self, verify},
    state_store::{Entry as StoredEntry, Init, LogPos, StateStore},
};
use crate::service::application::tests::private_temp;
use openraft::network::NetAppend;
use openraft::type_config::async_runtime::watch::WatchReceiver;
use openraft::{
    Entry, EntryPayload,
    network::RPCOption,
    raft::{AppendEntriesRequest, AppendError, AppendResult},
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const CLUSTER: [u8; 16] = [1; 16];
const OBSERVE: Duration = Duration::from_secs(10);
fn node(n: u64) -> NodeId {
    NodeId::new(n).unwrap()
}
fn log_id(term: u64, leader: u64, index: u64) -> Id {
    id(LogPos {
        term,
        leader,
        index,
    })
}
fn route() -> peer_wire::Route {
    peer_wire::Route {
        cluster: CLUSTER,
        source: 1,
        target: 2,
    }
}
fn reverse() -> peer_wire::Route {
    peer_wire::Route {
        cluster: CLUSTER,
        source: 2,
        target: 1,
    }
}
fn heartbeat() -> AppendEntriesRequest<Arx> {
    AppendEntriesRequest {
        vote: vote(StoredVote {
            term: 7,
            node: 1,
            committed: true,
        }),
        prev_log_id: None,
        leader_commit: None,
        entries: vec![],
    }
}
fn entries() -> AppendEntriesRequest<Arx> {
    let mut request = heartbeat();
    request.entries = vec![
        Entry {
            log_id: log_id(2, 9, 0),
            payload: EntryPayload::Blank,
        },
        Entry {
            log_id: log_id(7, 1, 1),
            payload: EntryPayload::Normal(Command::Remove {
                cluster: CLUSTER,
                node: node(2),
                proposed_at_ms: 102,
            }),
        },
    ];
    request
}
struct Identity {
    cert: CertificateDer<'static>,
    key: KeyPair,
}
impl Identity {
    fn digest(&self) -> KeyDigest {
        KeyDigest::of_spki(&self.key.subject_public_key_info()).unwrap()
    }
    fn private_key(&self) -> rustls::pki_types::PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.serialize_der()).into()
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    sm: SmAdapter,
    root: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    client: Identity,
    server: Identity,
}
impl Fixture {
    fn new() -> Self {
        let fixture = Self::unseeded();
        let applied = fixture
            .sm
            .0
            .lock()
            .unwrap()
            .apply(
                LogPos {
                    term: 1,
                    leader: 1,
                    index: 0,
                },
                &StoredEntry::Enrollment(Command::Found {
                    cluster: CLUSTER,
                    members: FoundMembers::new([
                        (node(1), fixture.client.digest()),
                        (node(2), fixture.server.digest()),
                    ])
                    .unwrap(),
                    proposed_at_ms: 100,
                }),
            )
            .unwrap();
        assert!(matches!(applied, Some(Outcome::Founded { replay: false })));
        fixture
    }

    fn unseeded() -> Self {
        let mut p = CertificateParams::default();
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = time::OffsetDateTime::from_unix_timestamp(800).unwrap();
        p.not_after = time::OffsetDateTime::from_unix_timestamp(20000).unwrap();
        let key = KeyPair::generate().unwrap();
        let root = p.self_signed(&key).unwrap().der().clone();
        let issuer = Issuer::new(p, key);
        let client = Self::issue(&issuer, CLUSTER, 1, 940, 10000);
        let server = Self::issue(&issuer, CLUSTER, 2, 940, 10000);
        let dir = private_temp();
        let store = StateStore::open(
            dir.path(),
            Init {
                cluster: CLUSTER,
                first_free: node(3),
            },
        )
        .unwrap();
        Self {
            _dir: dir,
            sm: SmAdapter(Arc::new(Mutex::new(store))),
            root,
            issuer,
            client,
            server,
        }
    }
    fn issue(
        issuer: &Issuer<'static, KeyPair>,
        cluster: [u8; 16],
        n: u64,
        not_before: i64,
        not_after: i64,
    ) -> Identity {
        let key = KeyPair::generate().unwrap();
        Self::sign(issuer, cluster, n, key, not_before, not_after)
    }
    fn reissue(
        issuer: &Issuer<'static, KeyPair>,
        cluster: [u8; 16],
        n: u64,
        identity: &Identity,
        not_before: i64,
        not_after: i64,
    ) -> Identity {
        Self::sign(
            issuer,
            cluster,
            n,
            KeyPair::try_from(identity.key.serialize_der()).unwrap(),
            not_before,
            not_after,
        )
    }
    fn sign(
        issuer: &Issuer<'static, KeyPair>,
        cluster: [u8; 16],
        n: u64,
        key: KeyPair,
        not_before: i64,
        not_after: i64,
    ) -> Identity {
        let mut p = CertificateParams::default();
        p.not_before = time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
        p.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        p.subject_alt_names = vec![SanType::URI(
            pki::node_uri(cluster, node(n)).try_into().unwrap(),
        )];
        Identity {
            cert: p.signed_by(&key, issuer).unwrap().der().clone(),
            key,
        }
    }
    fn verifier(&self) -> verify::PeerVerifier {
        verify::PeerVerifier::new(
            self.root.clone(),
            CLUSTER,
            peer_registry::registry(&self.sm),
        )
        .unwrap()
    }
    fn client_config(&self, identity: &Identity, expected: u64) -> Arc<ClientConfig> {
        Arc::new(
            verify::client_config(
                self.verifier().client(node(expected)),
                identity.cert.clone(),
                identity.private_key(),
                Arc::new(pki::FixedTime(1001)),
            )
            .unwrap(),
        )
    }
    fn server_config(&self, identity: &Identity) -> Arc<ServerConfig> {
        Arc::new(
            verify::server_config(
                self.verifier().server(),
                identity.cert.clone(),
                identity.private_key(),
                Arc::new(pki::FixedTime(1001)),
            )
            .unwrap(),
        )
    }
    fn remove(&self, n: u64) -> bool {
        let Ok(mut store) = self.sm.0.lock() else {
            return false;
        };
        matches!(
            store.apply(
                LogPos {
                    term: 1,
                    leader: 1,
                    index: 1
                },
                &StoredEntry::Enrollment(Command::Remove {
                    cluster: CLUSTER,
                    node: node(n),
                    proposed_at_ms: 101,
                }),
            ),
            Ok(Some(Outcome::Removed { replay: false }))
        )
    }
}
async fn connect(
    config: Arc<ClientConfig>,
    addr: std::net::SocketAddr,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(config)
        .connect_with(
            ServerName::try_from(verify::SERVER_NAME).unwrap(),
            tcp,
            |c| c.set_buffer_limit(Some(65536)),
        )
        .await
}
async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 44];
    stream.read_exact(&mut header).await?;
    let inspected = peer_wire::inspect_header(&header)
        .map_err(|_| io::Error::other("invalid test peer header"))?;
    let mut bytes = header.to_vec();
    bytes.resize(44 + inspected.payload_len, 0);
    stream.read_exact(&mut bytes[44..]).await?;
    Ok(bytes)
}
async fn clean_eof(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte).await? {
        0 => Ok(()),
        _ => Err(io::Error::other("extra test peer payload")),
    }
}
async fn send_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    fragmented: bool,
) -> io::Result<()> {
    if fragmented {
        for part in bytes.chunks(13) {
            stream.write_all(part).await?;
            stream.flush().await?;
        }
    } else {
        stream.write_all(bytes).await?;
    }
    stream.flush().await?;
    stream.shutdown().await
}

impl Fixture {
    fn owner(&self, n: u64, dispatch: Arc<dyn AppendDispatch>) -> TransportOwner {
        let identity = if n == 1 { &self.client } else { &self.server };
        self.owner_with(n, identity, dispatch)
    }
    fn owner_with(
        &self,
        n: u64,
        identity: &Identity,
        dispatch: Arc<dyn AppendDispatch>,
    ) -> TransportOwner {
        TransportOwner::new(
            CLUSTER,
            node(n),
            &self.sm,
            Credentials {
                root: self.root.clone(),
                leaf: identity.cert.clone(),
                key: identity.private_key(),
                time: Arc::new(pki::FixedTime(1001)),
            },
            dispatch,
        )
        .unwrap()
    }
}
struct Spy {
    calls: Mutex<Vec<Vec<u8>>>,
    answer: Mutex<Option<AppendResult<Arx>>>,
    unavailable: bool,
    panic: bool,
    entered: Mutex<Option<oneshot::Sender<()>>>,
    gate: Option<Arc<Semaphore>>,
}
impl Spy {
    // None is an explicit unavailable dispatcher for refusal-only fixtures.
    // Positive fixtures always provide the exact semantic result in advance.
    fn exact(answer: Option<AppendResult<Arx>>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(vec![]),
            answer: Mutex::new(answer),
            unavailable: false,
            panic: false,
            entered: Mutex::new(None),
            gate: None,
        })
    }
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}
impl AppendDispatch for Spy {
    fn append(&self, request: AppendEntriesRequest<Arx>) -> DispatchFuture {
        self.calls
            .lock()
            .unwrap()
            .push(peer_wire::encode_request(route(), &request).unwrap());
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        let answer = self.answer.lock().unwrap().clone();
        let unavailable = self.unavailable;
        let panic = self.panic;
        let gate = self.gate.clone();
        Box::pin(async move {
            if let Some(gate) = gate {
                let _permit = gate.acquire().await;
            }
            assert!(!panic, "deliberate transport dispatcher panic");
            if unavailable {
                Err(Refusal::Dispatch)
            } else {
                answer.ok_or(Refusal::Dispatch)
            }
        })
    }
}
fn events(owner: &TransportOwner) -> mpsc::Receiver<Event> {
    let (tx, rx) = mpsc::channel(512);
    *owner.shared.hooks.events.lock().unwrap() = Some(tx);
    rx
}
fn gate(owner: &TransportOwner, phase: Stage) -> Arc<Semaphore> {
    let gate = Arc::new(Semaphore::new(0));
    owner
        .shared
        .hooks
        .gates
        .lock()
        .unwrap()
        .insert(phase, gate.clone());
    gate
}
fn release(owner: &TransportOwner, phase: Stage, gate: &Semaphore) {
    owner.shared.hooks.gates.lock().unwrap().remove(&phase);
    gate.add_permits(64);
}
async fn observe(rx: &mut mpsc::Receiver<Event>, wanted: Event) -> bool {
    timeout(OBSERVE, async {
        while let Some(event) = rx.recv().await {
            if event == wanted {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}
async fn listening(owner: &mut TransportOwner) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    owner.listen_on(listener).unwrap();
    address
}
fn reclaimed(owner: &TransportOwner) -> bool {
    let state = owner.shared.state.lock().unwrap();
    state.finished
        && state.tasks.is_empty()
        && state.join_errors.is_empty()
        && state.accept.is_none()
        && state.resources.is_none()
        && state.keeper.is_none()
        && owner.shared.connections.available_permits() == 32
        && owner.shared.handshakes.available_permits() == 4
}
async fn bounded_close(owner: &mut TransportOwner) -> Result<(), Refusal> {
    timeout(Duration::from_secs(15), owner.close())
        .await
        .unwrap_or(Err(Refusal::Unclean))
}
fn independent_heartbeat() -> Vec<u8> {
    // Independent protocol fields, never the production request encoder.
    let mut payload = Vec::new();
    payload.extend(7u64.to_be_bytes());
    payload.extend(1u64.to_be_bytes());
    payload.extend([1, 0, 0, 0]);
    let mut bytes = b"ARXP\x02\x01\0\0".to_vec();
    bytes.extend((payload.len() as u32).to_be_bytes());
    bytes.extend(CLUSTER);
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(payload);
    bytes
}
async fn raw_request(
    f: &Fixture,
    owner: &mut TransportOwner,
    bytes: &[u8],
    fragmented: bool,
) -> io::Result<Vec<u8>> {
    let address = listening(owner).await;
    let exchange = async {
        let mut stream = connect(f.client_config(&f.client, 2), address).await?;
        send_frame(&mut stream, bytes, fragmented).await?;
        let reply = read_frame(&mut stream).await?;
        clean_eof(&mut stream).await?;
        Ok(reply)
    };
    timeout(OBSERVE, exchange)
        .await
        .unwrap_or_else(|_| Err(io::Error::other("test observation expired")))
}

async fn join_peer<T>(
    mut peer: tokio::task::JoinHandle<T>,
) -> Option<Result<T, tokio::task::JoinError>> {
    match timeout(OBSERVE, &mut peer).await {
        Ok(result) => Some(result),
        Err(_) => {
            peer.abort();
            let _ = peer.await;
            None
        }
    }
}

// Full-RPC recording fixtures use actual TLS identities and applied Registry.
struct RpcSpy {
    calls: Mutex<Vec<Vec<u8>>>,
    deny: bool,
    snapshot_vote: Option<BallotVote>,
    snapshot_gate: Option<Arc<Semaphore>>,
    snapshot_entered: Mutex<Option<oneshot::Sender<()>>>,
}
impl AppendDispatch for RpcSpy {
    fn append(&self, r: AppendEntriesRequest<Arx>) -> DispatchFuture {
        let last = r.entries.last().map(|e| e.log_id).or(r.prev_log_id);
        self.calls
            .lock()
            .unwrap()
            .push(peer_wire::encode_request(route(), &r).unwrap_or_default());
        Box::pin(async move { Ok(Ok(last)) })
    }
    fn ballot(&self, r: Ballot, pre: bool) -> BallotFuture {
        let bytes = peer_wire::encode_vote(
            route(),
            if pre {
                peer_wire::Kind::PreVoteRequest
            } else {
                peer_wire::Kind::VoteRequest
            },
            &r,
        );
        if let Ok(b) = bytes {
            self.calls.lock().unwrap().push(b);
        }
        let reply = BallotReply {
            vote: if pre {
                vote(StoredVote {
                    term: 2,
                    node: 1,
                    committed: false,
                })
            } else {
                r.vote
            },
            last_log_id: r.last_log_id,
            vote_granted: !self.deny,
        };
        Box::pin(async move { Ok(reply) })
    }
    fn snapshot(&self, v: BallotVote, s: Snapshot) -> SnapshotFuture {
        self.calls
            .lock()
            .unwrap()
            .push(peer_wire::encode_snapshot(route(), v, &s).unwrap_or_default());
        if let Some(entered) = self.snapshot_entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        let gate = self.snapshot_gate.clone();
        let v = self.snapshot_vote.unwrap_or(v);
        Box::pin(async move {
            if let Some(g) = gate {
                let _ = g.acquire().await;
            }
            Ok(openraft::raft::SnapshotResponse { vote: v })
        })
    }
}
fn rpc_spy(deny: bool) -> Arc<RpcSpy> {
    Arc::new(RpcSpy {
        calls: Mutex::new(Vec::new()),
        deny,
        snapshot_vote: None,
        snapshot_gate: None,
        snapshot_entered: Mutex::new(None),
    })
}
fn ballot_request() -> Ballot {
    Ballot {
        vote: vote(StoredVote {
            term: 7,
            node: 1,
            committed: false,
        }),
        last_log_id: Some(log_id(1, 1, 0)),
        leadership_transfer_from: Some(vote(StoredVote {
            term: 3,
            node: 8,
            committed: true,
        })),
    }
}
fn full_snapshot(f: &Fixture) -> Snapshot {
    Snapshot {
        meta: openraft::SnapshotMeta {
            last_log_id: Some(log_id(1, 1, 0)),
            last_membership: openraft::StoredMembership::default(),
        },
        snapshot: f.sm.0.lock().unwrap().snapshot(),
    }
}

fn learner_image(
    f: &Fixture,
    original: u64,
    receipt: bool,
    sm: &SmAdapter,
) -> Arc<peer_registry::LearnerGate> {
    use crate::cluster::join_receipt::{ExpectedIdentity, Origin};
    peer_registry::LearnerGate::new(
        sm,
        Arc::new(ExpectedIdentity {
            cluster: CLUSTER,
            node: node(2),
            key: f.server.digest(),
            ca: crate::cluster::pki::ca::fingerprint_of(&f.root),
            origin: Origin::Redeem {
                term: 1,
                leader: 1,
                index: original,
                anchors: vec![(1, *f.client.digest().as_bytes())],
            },
        }),
        "192.168.0.2:7001".parse().unwrap(),
        Arc::new(super::super::checked_clock::HostClock::new(0)),
        receipt,
    )
}

async fn listen_learner_for_test(
    f: &Fixture,
    sm: &SmAdapter,
    learner: Arc<peer_registry::LearnerGate>,
    spy: Arc<RpcSpy>,
) -> (TransportOwner, SocketAddr) {
    let creds = Credentials {
        root: f.root.clone(),
        leaf: f.server.cert.clone(),
        key: f.server.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let resources =
        make_resources_for_learner(CLUSTER, node(2), sm, creds, spy, Some(learner)).unwrap();
    let mut owner = TransportOwner::pending_founder(CLUSTER, node(2)).0;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    owner.publish(sm, resources, listener).unwrap();
    (owner, address)
}

async fn exchange_learner_for_test(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    frame: &[u8],
) -> io::Result<Vec<u8>> {
    timeout(OBSERVE, async {
        let mut stream = connect(config, address).await?;
        send_frame(&mut stream, frame, false).await?;
        let bytes = read_frame(&mut stream).await?;
        clean_eof(&mut stream).await?;
        Ok(bytes)
    })
    .await
    .map_err(|_| io::Error::other("learner exchange elapsed"))?
}

fn add_learner_membership(sm: &SmAdapter) {
    let membership = Members::new(
        vec![[1].into_iter().collect()],
        BTreeMap::from([(1, openraft::BasicNode::new("192.168.0.1:7001"))]),
    )
    .unwrap();
    sm.0.lock()
        .unwrap()
        .apply(
            LogPos {
                term: 1,
                leader: 1,
                index: 1,
            },
            &StoredEntry::Membership(super::super::encode(&membership).unwrap()),
        )
        .unwrap();
}
