// These FOUR tests compile in this assignment and MUST NOT execute before
// independent exact-source review. No founder, initialize, election or retry.

use crate::cluster::state_store::Released;

fn seed_learner(
    dir: &std::path::Path,
    f: &Fixture,
    m: &super::super::MembershipBlob,
    tail: Option<LogPos>,
    releases: &mut Vec<Released>,
) -> Result<Vec<u8>, &'static str> {
    use super::super::VoteLogStore;
    let init = Init {
        cluster: CLUSTER,
        first_free: node(3),
    };
    let e = StoredEntry::Enrollment(Command::Found {
        cluster: CLUSTER,
        members: FoundMembers::new([(node(1), f.client.digest()), (node(2), f.server.digest())])
            .map_err(|_| "found members")?,
        proposed_at_ms: 100,
    });
    let l0 = LogPos {
        term: 1,
        leader: 1,
        index: 0,
    };
    let l1 = LogPos { index: 1, ..l0 };
    let mut sm = StateStore::open(dir, init).map_err(|_| "seed sm open")?;
    releases.push(sm.released());
    if !matches!(
        sm.apply(l0, &e),
        Ok(Some(Outcome::Founded { replay: false }))
    ) {
        return Err("seed Found");
    }
    sm.apply(l1, &StoredEntry::Membership(m.clone()))
        .map_err(|_| "seed membership")?;
    let mut rows = vec![(l0, e), (l1, StoredEntry::Membership(m.clone()))];
    if let Some(p) = tail {
        sm.apply(p, &StoredEntry::Blank).map_err(|_| "seed tail")?;
        rows.push((p, StoredEntry::Blank));
    }
    let snapshot = sm.snapshot();
    let sr = sm.released();
    let mut log = VoteLogStore::open(dir, CLUSTER).map_err(|_| "seed log open")?;
    let lr = log.released();
    releases.push(lr.clone());
    log.append(&rows).map_err(|_| "seed log append")?;
    let v = StoredVote {
        term: if tail.is_some() { 3 } else { 2 },
        node: 1,
        committed: tail.is_some(),
    };
    log.save_vote(v).map_err(|_| "seed vote")?;
    if log.entries(0, 3, 3).map_err(|_| "seed read")? != rows
        || log.vote().map_err(|_| "seed read vote")? != Some(v)
    {
        return Err("seed readback");
    }
    drop(log);
    drop(sm);
    if !sr.is_set() || !lr.is_set() {
        return Err("seed release");
    }
    Ok(snapshot)
}
// Process-persistent ownership: cancellation of an observer never drops its worker.
// Entries are bounded by the four once-only histories. Incomplete joins retain
// the entire case; no background cleanup, abort, or clean result is fabricated.
type LearnerWorker = Arc<tokio::sync::Mutex<tokio::task::JoinHandle<Result<(), &'static str>>>>;
static LEARNER_WORKERS: Mutex<Vec<LearnerWorker>> = Mutex::new(Vec::new());
static LEARNER_EVIDENCE: Mutex<BTreeMap<u8, Vec<u8>>> = Mutex::new(BTreeMap::new());
static LEARNER_RETAINED: Mutex<Vec<Box<dyn std::any::Any + Send>>> = Mutex::new(Vec::new());
#[derive(Default, Debug, serde::Serialize)]
struct LearnerEvidence {
    #[serde(skip)]
    output: Option<std::path::PathBuf>,
    setup: Option<SetupEvidence>,
    artifact_error: Option<&'static str>,
    first: Option<&'static str>,
    startup: Option<&'static str>,
    body: Option<Result<(), &'static str>>,
    transport: Option<(String, String)>,
    reclaimed: Option<(bool, bool)>,
    shutdown: Option<serde_json::Value>,
    released: Option<(bool, bool)>,
    readback: Option<Result<(), &'static str>>,
    readback_observed: Option<bool>,
    readback_released: Option<(bool, bool, bool)>,
    weak_refused: Option<bool>,
}
#[derive(Debug, serde::Serialize)]
struct SetupEvidence {
    outcome: Result<(), &'static str>,
    dropped_reservations: Option<usize>,
    registered_store_releases: Vec<bool>,
    reopen: &'static str,
    unregistered_resources: &'static str,
}
type SetupAttempt<T> = Result<Result<T, &'static str>, Box<dyn std::any::Any + Send>>;
fn finish_learner_setup<T>(
    case: u8,
    evidence: &mut LearnerEvidence,
    attempt: SetupAttempt<T>,
    reservations: usize,
    releases: &[Released],
) -> Result<T, &'static str> {
    let result = attempt.unwrap_or(Err("setup panic; unregistered cleanup unconfirmed"));
    evidence.setup = Some(SetupEvidence {
        outcome: result.as_ref().map(|_| ()).map_err(|e| *e),
        dropped_reservations: result.is_err().then_some(reservations),
        registered_store_releases: releases.iter().map(Released::is_set).collect(),
        reopen: if result.is_err() {
            "not attempted: seed may be partial; reopen unconfirmed"
        } else {
            "deferred to normal joined teardown"
        },
        unregistered_resources: if result.is_err() {
            "setup future dropped; unregistered release unconfirmed"
        } else {
            "setup owners transferred to supervised history"
        },
    });
    if let Err(reason) = &result {
        evidence.fail(reason);
    }
    evidence.checkpoint(case);
    match result {
        Err(_) => Err(evidence.first.unwrap()),
        Ok(value) if evidence.first.is_some() => {
            // An unusable evidence destination must stop before Engine startup.
            drop(value);
            let reason = evidence.first.unwrap();
            let setup = evidence.setup.as_mut().unwrap();
            setup.outcome = Err(reason);
            setup.dropped_reservations = Some(reservations);
            setup.registered_store_releases = releases.iter().map(Released::is_set).collect();
            setup.reopen = "not attempted: evidence failed; reopen unconfirmed";
            setup.unregistered_resources = "setup owners dropped before Engine startup";
            evidence.checkpoint(case);
            Err(reason)
        }
        Ok(value) => Ok(value),
    }
}
fn learner_evidence_root(
    requested: Option<std::ffi::OsString>,
) -> Result<std::path::PathBuf, &'static str> {
    // Local commands set TMP/TEMP on D:. Hosted runners use their private temp.
    // Never fall back after a malformed explicit root.
    let root = if let Some(root) = requested {
        std::path::PathBuf::from(root)
    } else {
        let temp = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| "observer temp root")?;
        tempfile::Builder::new()
            .prefix("arx-m3-evidence-")
            .tempdir_in(temp)
            .map_err(|_| "observer private directory")?
            .keep()
    };
    if !root.is_absolute() || !root.is_dir() {
        return Err("unsafe observer root");
    }
    for ancestor in root.ancestors() {
        if observer_reparse(ancestor)? {
            return Err("observer reparse point");
        }
    }
    Ok(root)
}
impl LearnerEvidence {
    fn checkpoint(&mut self, case: u8) {
        if self.output.is_none() {
            match learner_evidence_root(std::env::var_os("ARX_OBSERVER_ROOT")) {
                Ok(root) => self.output = Some(root),
                Err(reason) => self.fail(reason),
            }
        }
        if let Err(reason) = self.save(case) {
            self.artifact_error = Some(reason);
            self.fail("evidence artifact write failed");
        }
        let bytes = serde_json::to_vec(self).expect("bounded static evidence");
        // Failure evidence survives artifact errors in memory AND captured logs.
        if self.first.is_some() {
            eprintln!("ARX learner evidence: {}", String::from_utf8_lossy(&bytes));
        }
        LEARNER_EVIDENCE.lock().unwrap().insert(case, bytes);
    }
    fn fail(&mut self, reason: &'static str) {
        self.first.get_or_insert(reason);
    }
    fn save(&self, case: u8) -> Result<(), &'static str> {
        let root = self.output.as_ref().ok_or("observer root")?;
        for ancestor in root.ancestors() {
            if observer_reparse(ancestor)? {
                return Err("observer reparse point");
            }
        }
        let destination = root.join(format!("learner-{case}-evidence.json"));
        match std::fs::symlink_metadata(&destination) {
            Ok(_) if observer_reparse(&destination)? => return Err("evidence reparse point"),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("evidence metadata"),
        }
        std::fs::write(
            destination,
            serde_json::to_vec_pretty(self).map_err(|_| "evidence encode")?,
        )
        .map_err(|_| "evidence write")
    }
}
fn observer_reparse(path: &std::path::Path) -> Result<bool, &'static str> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "observer metadata")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Ok(metadata.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    {
        Ok(metadata.file_type().is_symlink())
    }
}
async fn supervised_learner_once(case: u8) -> Result<(), &'static str> {
    let worker = {
        let mut workers = LEARNER_WORKERS.lock().map_err(|_| "supervisor lock")?;
        if case >= 4 || workers.len() >= 4 {
            return Err("once-only supervisor full");
        }
        let worker = Arc::new(tokio::sync::Mutex::new(tokio::spawn(async move {
            learner_once(case).await
        })));
        workers.push(worker.clone());
        worker
    };
    observe_learner_worker(worker).await
}
async fn observe_learner_worker(worker: LearnerWorker) -> Result<(), &'static str> {
    let mut handle = worker.lock().await;
    (&mut *handle).await.map_err(|_| "supervisor join")?
}
use super::super::{ConsensusNode, Engine, MembershipBlob, Params, VoteLogStore, WireMembership};
use futures_util::FutureExt;
use openraft::network::{NetSnapshot, NetVote, RaftNetworkFactory};

struct LearnerSetup {
    f: Fixture,
    sa: SocketAddr,
    ra: SocketAddr,
    sl: TcpListener,
    rl: TcpListener,
    m: MembershipBlob,
    sd: std::path::PathBuf,
    rd: std::path::PathBuf,
    original: Vec<u8>,
    sender_original: Vec<u8>,
    donor_snapshot: Option<Vec<u8>>,
    init: Init,
    original_enrollment: Vec<u8>,
    sender_release: Released,
    sender_weak: std::sync::Weak<Mutex<StateStore>>,
    sender: TransportOwner,
    sf: PeerFactory,
    receiver: TransportOwner,
    pending: AppendClient,
    pending_refused: bool,
}

async fn reserve_learner_peers(
    reservations: &mut usize,
) -> Result<(TcpListener, TcpListener, SocketAddr, SocketAddr), &'static str> {
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let sl = TcpListener::bind(loopback)
        .await
        .map_err(|_| "sender reservation")?;
    *reservations += 1;
    let rl = TcpListener::bind(loopback)
        .await
        .map_err(|_| "receiver reservation")?;
    *reservations += 1;
    let sa = sl.local_addr().map_err(|_| "sender address")?;
    let ra = rl.local_addr().map_err(|_| "receiver address")?;
    if sa.ip() != loopback.ip()
        || ra.ip() != loopback.ip()
        || sa.port() == 0
        || ra.port() == 0
        || sa == ra
    {
        return Err("reservation identity");
    }
    Ok((sl, rl, sa, ra))
}

async fn seed_learner_run(
    case: u8,
    reservations: &mut usize,
    setup_releases: &mut Vec<Released>,
) -> Result<(LearnerSetup, PeerFactory), &'static str> {
    let mut f = Fixture::new();
    setup_releases.push(
        f.sm.0
            .lock()
            .map_err(|_| "fixture release observer")?
            .released(),
    );
    let (sl, rl, sa, ra) = reserve_learner_peers(reservations).await?;
    let m = MembershipBlob::new(
        WireMembership::new(
            vec![std::collections::BTreeSet::from([1])],
            BTreeMap::from([(1, sa.to_string()), (2, ra.to_string())]),
        )
        .map_err(|_| "membership")?
        .encode()
        .map_err(|_| "membership encoding")?,
    )
    .map_err(|_| "membership bounds")?;
    let sd = private_temp().keep();
    let rd = private_temp().keep();
    let original = seed_learner(&rd, &f, &m, None, setup_releases)?;
    let sender_original = seed_learner(&sd, &f, &m, None, setup_releases)?;
    let donor_snapshot = if case == 3 {
        let donor = private_temp().keep();
        Some(seed_learner(
            &donor,
            &f,
            &m,
            Some(LogPos {
                term: 1,
                leader: 1,
                index: 2,
            }),
            setup_releases,
        )?)
    } else {
        None
    };
    let init = Init {
        cluster: CLUSTER,
        first_free: node(3),
    };
    f.sm = SmAdapter(Arc::new(Mutex::new(
        StateStore::open(&sd, init).map_err(|_| "sender reopen")?,
    )));
    let mut original_enrollment = Vec::new();
    crate::cluster::enrollment::codec::encode(
        f.sm.0.lock().map_err(|_| "sender enrollment lock")?.state(),
        &mut original_enrollment,
    );
    let sender_release = f.sm.0.lock().map_err(|_| "sender lock")?.released();
    setup_releases.push(sender_release.clone());
    let sender_weak = Arc::downgrade(&f.sm.0);
    let credentials = |identity: &Identity| Credentials {
        root: f.root.clone(),
        leaf: identity.cert.clone(),
        key: identity.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let (sender, mut sf) = TransportOwner::pending(CLUSTER, node(1), credentials(&f.client));
    sf.loopback = true;
    let (receiver, mut rf) = TransportOwner::pending(CLUSTER, node(2), credentials(&f.server));
    rf.loopback = true;
    let mut pending = sf
        .new_client(2, &openraft::BasicNode::new(ra.to_string()))
        .await;
    let pending_refused = pending
        .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
        .await
        .is_err();
    Ok((
        LearnerSetup {
            f,
            sa,
            ra,
            sl,
            rl,
            m,
            sd,
            rd,
            original,
            sender_original,
            donor_snapshot,
            init,
            original_enrollment,
            sender_release,
            sender_weak,
            sender,
            sf,
            receiver,
            pending,
            pending_refused,
        },
        rf,
    ))
}

type LearnerStartup =
    Result<Result<ConsensusNode, super::super::StartError>, tokio::task::JoinError>;

async fn start_learner(
    case: u8,
    evidence: &mut LearnerEvidence,
    rd: &std::path::Path,
    init: Init,
    rf: PeerFactory,
) -> (bool, LearnerStartup) {
    let rdir = rd.to_owned();
    let mut startup =
        tokio::spawn(
            async move { ConsensusNode::start(2, &rdir, init, Params::default(), rf).await },
        );
    // Preserve sole startup handle on observation expiry. Never abort/drop/retry it.
    let (startup_observed, started) = if let Ok(r) = timeout(OBSERVE, &mut startup).await {
        (true, r)
    } else {
        evidence.startup = Some("observation expired; startup worker retained");
        evidence.fail("startup observation expired");
        evidence.checkpoint(case);
        (false, startup.await)
    };
    evidence.startup = Some(if startup_observed {
        "observed"
    } else {
        "observation expired; worker joined"
    });
    if !startup_observed {
        evidence.fail("startup observation expired");
    }
    evidence.checkpoint(case);
    (startup_observed, started)
}

async fn retain_failed_learner(
    case: u8,
    evidence: &mut LearnerEvidence,
    setup: LearnerSetup,
    join_failed: bool,
) -> &'static str {
    let LearnerSetup {
        mut sender,
        mut receiver,
        f,
        rd,
        init,
        sl,
        rl,
        sf,
        pending,
        ..
    } = setup;
    evidence.startup = Some(if join_failed {
        "startup worker join failed"
    } else {
        "startup Fatal before node returned"
    });
    evidence.fail("startup failed; Engine cleanup unconfirmed");
    let sc = sender.close().await;
    let rc = receiver.close().await;
    evidence.transport = Some((format!("{sc:?}"), format!("{rc:?}")));
    evidence.reclaimed = Some((reclaimed(&sender), reclaimed(&receiver)));
    evidence.checkpoint(case);
    // Pre-return Fatal exposes no Engine/release handle. Only attempt one
    // owned offline reopen after transport joins; it cannot erase Fatal.
    if sender.joined() && receiver.joined() {
        let rdir = rd.clone();
        let mut reopen = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
            let log = VoteLogStore::open(&rdir, CLUSTER).map_err(|_| "fatal log reopen")?;
            let sm = StateStore::open(&rdir, init).map_err(|_| "fatal state reopen")?;
            let lr = log.released();
            let sr = sm.released();
            drop(log);
            drop(sm);
            if !lr.is_set() || !sr.is_set() {
                return Err("fatal reopened stores release");
            }
            Ok(())
        });
        let result = if let Ok(r) = timeout(OBSERVE, &mut reopen).await {
            evidence.readback_observed = Some(true);
            r
        } else {
            evidence.readback_observed = Some(false);
            evidence.checkpoint(case);
            reopen.await
        };
        evidence.readback = Some(result.unwrap_or(Err("fatal readback worker join")));
        evidence.checkpoint(case);
    }
    LEARNER_RETAINED
        .lock()
        .unwrap()
        .push(Box::new((sender, receiver, f, sl, rl, sf, pending)));
    evidence.first.unwrap()
}

struct LearnerRpc<'a> {
    startup_observed: bool,
    pending_refused: bool,
    receiver_node: &'a ConsensusNode,
    receiver: &'a mut TransportOwner,
    sender: &'a mut TransportOwner,
    sf: &'a mut PeerFactory,
    f: &'a Fixture,
    sl: TcpListener,
    rl: TcpListener,
    sa: SocketAddr,
    ra: SocketAddr,
    m: &'a MembershipBlob,
    donor_snapshot: Option<&'a Vec<u8>>,
    expected_snapshot: &'a mut Option<Vec<u8>>,
}

async fn exercise_learner(case: u8, run: LearnerRpc<'_>) -> Result<(), &'static str> {
    let LearnerRpc {
        startup_observed,
        pending_refused,
        receiver_node,
        receiver,
        sender,
        sf,
        f,
        sl,
        rl,
        sa,
        ra,
        m,
        donor_snapshot,
        expected_snapshot,
    } = run;
    if !startup_observed || !pending_refused {
        return Err("startup/Pending observation");
    }
    let sm = receiver_node.sm.as_ref().ok_or("receiver sm")?;
    let raft = receiver_node.raft.as_ref().ok_or("receiver raft")?;
    receiver
        .attach_reserved(
            sm,
            Arc::new(super::super::peer_network::EngineDispatch { raft: raft.clone() }),
            rl,
            ra,
        )
        .map_err(|_| "receiver attach")?;
    sender
        .attach_reserved(&f.sm, Spy::exact(None), sl, sa)
        .map_err(|_| "sender attach")?;
    let metrics = raft.metrics();
    let initial = metrics.borrow_watched().clone();
    drop(metrics);
    let expected_membership = openraft::StoredMembership::new(
        Some(log_id(1, 1, 1)),
        super::super::decode(m).map_err(|_| "initial membership decode")?,
    );
    if *initial.membership_config != expected_membership
        || *initial.committed_membership_config != expected_membership
        || initial.state != openraft::ServerState::Learner
        || initial.last_applied != Some(log_id(1, 1, 1))
        || initial.local_committed != Some(log_id(1, 1, 1))
        || initial.vote
            != vote(StoredVote {
                term: 2,
                node: 1,
                committed: false,
            })
    {
        return Err("initial learner state");
    }
    let c = sf
        .new_client(2, &openraft::BasicNode::new(ra.to_string()))
        .await;
    let snapshot = LearnerSnapshot {
        sf,
        ra,
        m,
        sm,
        donor_snapshot,
        expected_snapshot,
    };
    exercise_learner_rpc(case, c, snapshot, raft).await
}

struct LearnerSnapshot<'a> {
    sf: &'a mut PeerFactory,
    ra: SocketAddr,
    m: &'a MembershipBlob,
    sm: &'a SmAdapter,
    donor_snapshot: Option<&'a Vec<u8>>,
    expected_snapshot: &'a mut Option<Vec<u8>>,
}

async fn exercise_learner_rpc(
    case: u8,
    mut c: AppendClient,
    snapshot: LearnerSnapshot<'_>,
    raft: &Engine,
) -> Result<(), &'static str> {
    let v3 = vote(StoredVote {
        term: 3,
        node: 1,
        committed: case >= 2,
    });
    let l1 = log_id(1, 1, 1);
    if case == 3 {
        return exercise_learner_snapshot(snapshot, raft, v3).await;
    }
    match case {
        0 | 1 => {
            let r = Ballot {
                vote: v3,
                last_log_id: Some(l1),
                leadership_transfer_from: None,
            };
            let reply = if case == 0 {
                c.pre_vote(r, RPCOption::new(Duration::from_secs(4))).await
            } else {
                c.vote(r, RPCOption::new(Duration::from_secs(4))).await
            }
            .map_err(|_| "learner ballot RPC")?;
            if reply
                != (BallotReply {
                    vote: if case == 0 {
                        vote(StoredVote {
                            term: 2,
                            node: 1,
                            committed: false,
                        })
                    } else {
                        v3
                    },
                    vote_granted: true,
                    last_log_id: Some(l1),
                })
            {
                return Err("learner exact ballot reply");
            }
        }
        2 => {
            let a2 = log_id(3, 1, 2);
            let r = AppendEntriesRequest {
                vote: v3,
                prev_log_id: Some(l1),
                entries: vec![Entry {
                    log_id: a2,
                    payload: EntryPayload::Blank,
                }],
                leader_commit: Some(a2),
            };
            if c.append_entries(r, RPCOption::new(Duration::from_secs(4)))
                .await
                .map_err(|_| "learner append RPC")?
                != Ok(Some(a2))
            {
                return Err("learner exact append");
            }
            raft.wait(Some(OBSERVE))
                .applied_index(Some(2), "learner append applied")
                .await
                .map_err(|_| "append application observation")?;
        }
        _ => return Err("case"),
    }
    Ok(())
}

async fn exercise_learner_snapshot(
    snapshot: LearnerSnapshot<'_>,
    raft: &Engine,
    v3: openraft::Vote<super::super::LeaderId>,
) -> Result<(), &'static str> {
    let LearnerSnapshot {
        sf,
        ra,
        m,
        sm,
        donor_snapshot,
        expected_snapshot,
    } = snapshot;
    let l1 = log_id(1, 1, 1);
    let bs = donor_snapshot.cloned().ok_or("snapshot donor")?;
    let meta = openraft::SnapshotMeta {
        last_log_id: Some(log_id(1, 1, 2)),
        last_membership: openraft::StoredMembership::new(
            Some(l1),
            super::super::decode(m).map_err(|_| "snapshot membership")?,
        ),
    };
    let mut c = sf
        .new_snapshot_client(2, &openraft::BasicNode::new(ra.to_string()))
        .await;
    let reply = c
        .full_snapshot(
            v3,
            Snapshot {
                meta,
                snapshot: bs.clone(),
            },
            std::future::pending(),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await
        .map_err(|_| "learner snapshot RPC")?;
    *expected_snapshot = Some(bs.clone());
    if reply.vote != v3 {
        return Err("snapshot exact reply");
    }
    raft.wait(Some(OBSERVE))
        .applied_index(Some(2), "learner snapshot applied")
        .await
        .map_err(|_| "snapshot applied observation")?;
    raft.wait(Some(OBSERVE))
        .purged(Some(log_id(1, 1, 2)), "learner snapshot purge")
        .await
        .map_err(|_| "snapshot purge observation")?;
    if sm
        .0
        .try_lock()
        .map_err(|_| "snapshot read lock")?
        .snapshot()
        != bs
    {
        return Err("snapshot installed bytes");
    }
    Ok(())
}

async fn close_learner_transport(
    case: u8,
    evidence: &mut LearnerEvidence,
    body: Result<(), &'static str>,
    sender: &mut TransportOwner,
    receiver: &mut TransportOwner,
) {
    // No test assertions/panic before explicit joins and unchanged node shutdown.
    evidence.body = Some(body);
    if let Err(reason) = body {
        evidence.fail(reason);
    }
    evidence.checkpoint(case);
    let sc = timeout(Duration::from_secs(15), sender.close())
        .await
        .unwrap_or(Err(Refusal::Deadline));
    let rc = timeout(Duration::from_secs(15), receiver.close())
        .await
        .unwrap_or(Err(Refusal::Deadline));
    evidence.transport = Some((format!("{sc:?}"), format!("{rc:?}")));
    evidence.reclaimed = Some((reclaimed(sender), reclaimed(receiver)));
    if sc.is_err() || rc.is_err() {
        evidence.fail("transport close failed");
    }
    evidence.checkpoint(case);
}

async fn shutdown_learner_node(receiver_node: &mut ConsensusNode, evidence: &mut LearnerEvidence) {
    let shutdown = receiver_node.shutdown().await;
    evidence.shutdown = Some(match &shutdown {
        Ok(()) => serde_json::json!({"outcome": "Ok"}),
        Err(super::super::Orphaned(r)) => serde_json::json!({
            "outcome": "Orphaned", "first": format!("{:?}", r.first),
            "engine": format!("{:?}", r.engine), "engine_ms": r.engine_ms,
            "owners_done_at_start": r.owners_done_at_start, "owners_waited": r.owners_waited,
            "owners_left": r.owners_left, "owners_panicked": r.owners_panicked,
            "last_owner_join_ms": r.last_owner_join_ms, "propose_held": r.propose_held,
            "read_held": r.read_held, "log_strong": r.log_strong, "sm_strong": r.sm_strong,
            "total_ms": r.total_ms
        }),
    });
    if shutdown.is_err() {
        evidence.fail("node shutdown failed");
    }
}

fn learner_readback_rows(
    case: u8,
    m: &MembershipBlob,
    k1: KeyDigest,
    k2: KeyDigest,
) -> Result<Vec<(LogPos, StoredEntry)>, &'static str> {
    let e = StoredEntry::Enrollment(Command::Found {
        cluster: CLUSTER,
        members: FoundMembers::new([(node(1), k1), (node(2), k2)])
            .map_err(|_| "readback key members")?,
        proposed_at_ms: 100,
    });
    let mut rows = vec![
        (
            LogPos {
                term: 1,
                leader: 1,
                index: 0,
            },
            e,
        ),
        (
            LogPos {
                term: 1,
                leader: 1,
                index: 1,
            },
            StoredEntry::Membership(m.clone()),
        ),
    ];
    if case == 2 {
        rows.push((
            LogPos {
                term: 3,
                leader: 1,
                index: 2,
            },
            StoredEntry::Blank,
        ));
    }
    if case == 3 {
        rows.clear();
    }
    Ok(rows)
}

struct LearnerReadback {
    case: u8,
    rd: std::path::PathBuf,
    sd: std::path::PathBuf,
    init: Init,
    m: MembershipBlob,
    expected_snapshot: Option<Vec<u8>>,
    expected_rows: Vec<(LogPos, StoredEntry)>,
    k1: KeyDigest,
    k2: KeyDigest,
    original_enrollment: Vec<u8>,
    sender_original: Vec<u8>,
}

type LearnerReadbackResult = Result<(Result<(), &'static str>, (bool, bool, bool)), &'static str>;

fn learner_readback(input: LearnerReadback) -> LearnerReadbackResult {
    let LearnerReadback {
        case,
        rd,
        sd,
        init,
        m,
        expected_snapshot,
        expected_rows,
        k1,
        k2,
        original_enrollment,
        sender_original,
    } = input;
    let mut log = VoteLogStore::open(&rd, CLUSTER).map_err(|_| "receiver log reopen")?;
    let sm = StateStore::open(&rd, init).map_err(|_| "receiver state reopen")?;
    let lr = log.released();
    let sr = sm.released();
    let receiver_result = (|| -> Result<(), &'static str> {
        let expected = LogPos {
            term: if case == 2 { 3 } else { 1 },
            leader: 1,
            index: if case >= 2 { 2 } else { 1 },
        };
        if sm.applied() != Some(expected)
            || sm.membership()
                != Some(&(
                    LogPos {
                        term: 1,
                        leader: 1,
                        index: 1,
                    },
                    m,
                ))
        {
            return Err("reopened position/membership");
        }
        if log.vote().map_err(|_| "reopen vote")?
            != Some(StoredVote {
                term: if case == 0 { 2 } else { 3 },
                node: 1,
                committed: case >= 2,
            })
        {
            return Err("persisted vote");
        }
        if expected_snapshot.is_some_and(|b| sm.snapshot() != b) {
            return Err("reopened snapshot bytes");
        }
        if log.entries(0, 3, 3).map_err(|_| "reopened rows")? != expected_rows {
            return Err("reopened exact rows");
        }
        if sm.state().authorize_peer(CLUSTER, node(1), k1).is_err()
            || sm.state().authorize_peer(CLUSTER, node(2), k2).is_err()
        {
            return Err("reopened applied registry");
        }

        let state = log.log_state().map_err(|_| "reopened log state")?;
        if state.last != Some(expected)
            || state.purged != if case == 3 { Some(expected) } else { None }
        {
            return Err("reopened log bounds");
        }
        if log.live().map_err(|_| "reopen live")?
            != if case == 3 {
                0
            } else if case == 2 {
                3
            } else {
                2
            }
        {
            return Err("reopened row count");
        }
        super::super::preflight(&mut log, &sm).map_err(|_| "reopened preflight")?;
        let mut enrollment = Vec::new();
        crate::cluster::enrollment::codec::encode(sm.state(), &mut enrollment);
        if enrollment != original_enrollment {
            return Err("receiver enrollment bytes changed");
        }
        Ok(())
    })();
    drop(log);
    drop(sm);
    let sender_result = (|| -> Result<bool, &'static str> {
        let sender = StateStore::open(&sd, init).map_err(|_| "sender state reopen")?;
        if sender.snapshot() != sender_original {
            return Err("sender seed changed");
        }
        let ss = sender.released();
        drop(sender);
        Ok(ss.is_set())
    })();
    let releases = (
        lr.is_set(),
        sr.is_set(),
        sender_result.as_ref().is_ok_and(|v| *v),
    );
    let result = receiver_result.and(sender_result.map(|_| ()));
    Ok::<_, &'static str>((result, releases))
}

async fn observe_learner_readback(evidence: &mut LearnerEvidence, input: LearnerReadback) {
    let case = input.case;
    let mut readback = tokio::task::spawn_blocking(move || learner_readback(input));
    let (readback_observed, reopened) = if let Ok(r) = timeout(OBSERVE, &mut readback).await {
        (true, r)
    } else {
        evidence.readback_observed = Some(false);
        evidence.fail("readback observation expired; worker retained");
        evidence.checkpoint(case);
        (false, readback.await)
    };
    let reopened = match reopened.unwrap_or(Err("readback worker join")) {
        Ok((result, releases)) => {
            evidence.readback_released = Some(releases);
            if let Err(reason) = result {
                evidence.fail(reason);
            }
            if releases != (true, true, true) {
                evidence.fail("reopened stores not released");
            }
            result
        }
        Err(reason) => Err(reason),
    };
    evidence.readback = Some(reopened);
    evidence.readback_observed = Some(readback_observed);
    if !readback_observed {
        evidence.fail("readback observation expired; worker joined");
    }
    if let Err(reason) = reopened {
        evidence.fail(reason);
    }
}

async fn verify_learner_transport_closed(
    case: u8,
    evidence: &mut LearnerEvidence,
    pending: &mut AppendClient,
    sender: &TransportOwner,
    receiver: &TransportOwner,
) {
    let weak_refused = pending
        .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
        .await
        .is_err();
    evidence.weak_refused = Some(weak_refused);
    if !weak_refused {
        evidence.fail("closed weak client accepted");
    }
    if !reclaimed(sender) || !reclaimed(receiver) {
        evidence.fail("transport units not reclaimed");
    }
    evidence.checkpoint(case);
}

async fn learner_once(case: u8) -> Result<(), &'static str> {
    let mut evidence = LearnerEvidence::default();
    evidence.checkpoint(case);
    let mut reservations = 0;
    let mut setup_releases = Vec::new();
    // The scope drops sockets and stores before terminal setup evidence.
    let setup = std::panic::AssertUnwindSafe(seed_learner_run(
        case,
        &mut reservations,
        &mut setup_releases,
    ))
    .catch_unwind()
    .await;
    let (setup, rf) =
        finish_learner_setup(case, &mut evidence, setup, reservations, &setup_releases)?;
    run_learner_case(case, &mut evidence, setup, rf).await
}

async fn run_learner_case(
    case: u8,
    evidence: &mut LearnerEvidence,
    mut setup: LearnerSetup,
    rf: PeerFactory,
) -> Result<(), &'static str> {
    let (startup_observed, started) =
        start_learner(case, evidence, &setup.rd, setup.init, rf).await;
    let mut receiver_node = match started {
        Ok(Ok(node)) => node,
        failure => {
            return Err(retain_failed_learner(case, evidence, setup, failure.is_err()).await);
        }
    };
    let log_release = receiver_node.log_released.clone();
    let sm_release = receiver_node.sm_released.clone();
    let log_weak = receiver_node.log_weak.clone();
    let sm_weak = receiver_node.sm_weak.clone();
    let mut expected_snapshot = (case < 2).then(|| setup.original.clone());
    let outcome = std::panic::AssertUnwindSafe(exercise_learner(
        case,
        LearnerRpc {
            startup_observed,
            pending_refused: setup.pending_refused,
            receiver_node: &receiver_node,
            receiver: &mut setup.receiver,
            sender: &mut setup.sender,
            sf: &mut setup.sf,
            f: &setup.f,
            sl: setup.sl,
            rl: setup.rl,
            sa: setup.sa,
            ra: setup.ra,
            m: &setup.m,
            donor_snapshot: setup.donor_snapshot.as_ref(),
            expected_snapshot: &mut expected_snapshot,
        },
    ))
    .catch_unwind()
    .await;
    let body = outcome.unwrap_or(Err("fixture body panic"));
    close_learner_transport(case, evidence, body, &mut setup.sender, &mut setup.receiver).await;
    if !setup.sender.joined() || !setup.receiver.joined() {
        evidence.fail("transport cleanup unconfirmed; node shutdown withheld");
        evidence.checkpoint(case);
        LEARNER_RETAINED.lock().unwrap().push(Box::new((
            setup.sender,
            setup.receiver,
            receiver_node,
            setup.f,
            setup.sf,
            setup.pending,
        )));
        return Err(evidence.first.unwrap());
    }
    shutdown_learner_node(&mut receiver_node, evidence).await;
    let owners_released = log_release.is_set()
        && sm_release.is_set()
        && log_weak.strong_count() == 0
        && sm_weak.strong_count() == 0;
    drop(receiver_node);
    drop(setup.f.sm);
    let sender_released = setup.sender_release.is_set() && setup.sender_weak.strong_count() == 0;
    evidence.released = Some((owners_released, sender_released));
    if !owners_released || !sender_released {
        evidence.fail("store release incomplete");
    }
    evidence.checkpoint(case);
    // Weak factory/client handles remain live during exact same-directory readback.
    let k1 = setup.f.client.digest();
    let k2 = setup.f.server.digest();
    let expected_rows = learner_readback_rows(case, &setup.m, k1, k2)?;
    observe_learner_readback(
        evidence,
        LearnerReadback {
            case,
            rd: setup.rd,
            sd: setup.sd,
            init: setup.init,
            m: setup.m,
            expected_snapshot,
            expected_rows,
            k1,
            k2,
            original_enrollment: setup.original_enrollment,
            sender_original: setup.sender_original,
        },
    )
    .await;
    verify_learner_transport_closed(
        case,
        evidence,
        &mut setup.pending,
        &setup.sender,
        &setup.receiver,
    )
    .await;
    // Factories and weak clients outlive all reopen oracles.
    drop((setup.sf, setup.pending));
    match evidence.first {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}
#[tokio::test]
async fn rpc_learner_p_once() {
    assert_eq!(supervised_learner_once(0).await, Ok(()));
}
#[tokio::test]
async fn rpc_learner_v_once() {
    assert_eq!(supervised_learner_once(1).await, Ok(()));
}
#[tokio::test]
async fn rpc_learner_a_once() {
    assert_eq!(supervised_learner_once(2).await, Ok(()));
}
#[tokio::test]
async fn rpc_learner_s_once() {
    assert_eq!(supervised_learner_once(3).await, Ok(()));
}

#[test]
fn rpc_evidence_keeps_first_failure_and_retained_ownership() {
    let mut e = LearnerEvidence {
        body: Some(Err("body first")),
        ..Default::default()
    };
    e.fail("body first");
    e.transport = Some(("Unclean".into(), "Ok".into()));
    e.fail("cleanup later");
    e.readback = Some(Err("readback last"));
    e.fail("readback last");
    let bytes = serde_json::to_vec(&e).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded["first"], "body first");
    assert_eq!(decoded["body"]["Err"], "body first");
    assert_eq!(decoded["readback"]["Err"], "readback last");
    let owner = Arc::new(());
    let weak = Arc::downgrade(&owner);
    LEARNER_RETAINED.lock().unwrap().push(Box::new(owner));
    assert_eq!(weak.strong_count(), 1);
    let retained = LEARNER_RETAINED.lock().unwrap().pop().unwrap();
    assert_eq!(weak.strong_count(), 1);
    drop(retained);
    assert_eq!(weak.strong_count(), 0);
}
#[tokio::test]
async fn rpc_setup_error_and_panic_preserve_cleanup_evidence() {
    use futures_util::FutureExt;
    for panic in [false, true] {
        let dir = private_temp();
        let output = learner_evidence_root(None).unwrap();
        let mut evidence = LearnerEvidence {
            output: Some(output.clone()),
            ..Default::default()
        };
        let init = Init {
            cluster: CLUSTER,
            first_free: node(3),
        };
        let mut releases = Vec::new();
        let mut reservations = 0;
        let mut address = None;
        let attempt: SetupAttempt<()> = std::panic::AssertUnwindSafe(async {
            let store = StateStore::open(dir.path(), init).unwrap();
            releases.push(store.released());
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bound = socket.local_addr().unwrap();
            address = Some(bound);
            reservations += 1;
            assert!(!panic, "controlled setup panic, no Engine");
            // A genuine second reservation failure after a store and socket exist.
            TcpListener::bind(bound)
                .await
                .map_err(|_| "receiver reservation")?;
            Err("unexpected second bind")
        })
        .catch_unwind()
        .await;
        let result = finish_learner_setup(0, &mut evidence, attempt, reservations, &releases);
        let bytes = std::fs::read(output.join("learner-0-evidence.json")).unwrap();
        let recorded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let expected = if panic {
            "setup panic; unregistered cleanup unconfirmed"
        } else {
            "receiver reservation"
        };
        // Independent safe cleanup observations; never start or retry an Engine.
        let rebound = TcpListener::bind(address.unwrap()).await;
        let reopened = StateStore::open(dir.path(), init).unwrap();
        let reopen_release = reopened.released();
        drop(reopened);
        let cleanup =
            rebound.is_ok() && reopen_release.is_set() && releases.iter().all(Released::is_set);
        drop(rebound);
        assert!(cleanup);
        assert_eq!(result, Err(expected));
        assert_eq!(recorded["first"], expected);
        assert_eq!(recorded["setup"]["outcome"]["Err"], expected);
        assert_eq!(recorded["setup"]["dropped_reservations"], 1);
        assert_eq!(
            recorded["setup"]["registered_store_releases"],
            serde_json::json!([true])
        );
        assert!(
            recorded["setup"]["reopen"]
                .as_str()
                .unwrap()
                .contains("unconfirmed")
        );
    }
}
#[test]
fn rpc_evidence_portable_roots_and_write_failure_preserve_primary() {
    let fallback = learner_evidence_root(None).unwrap();
    assert!(fallback.is_absolute() && fallback.is_dir());
    assert!(learner_evidence_root(Some("relative-root".into())).is_err());
    assert_eq!(
        learner_evidence_root(Some(fallback.clone().into_os_string())).unwrap(),
        fallback
    );
    let mut evidence = LearnerEvidence {
        output: Some(fallback.join("missing")),
        ..Default::default()
    };
    let attempt: SetupAttempt<()> = Ok(Err("setup original"));
    assert_eq!(
        finish_learner_setup(1, &mut evidence, attempt, 0, &[]),
        Err("setup original")
    );
    let bytes = LEARNER_EVIDENCE.lock().unwrap().get(&1).unwrap().clone();
    let recorded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(recorded["first"], "setup original");
    assert!(!recorded["artifact_error"].is_null());
    assert_eq!(recorded["setup"]["outcome"]["Err"], "setup original");
    // If setup succeeds but evidence cannot be written, its owners are dropped
    // and startup is refused, with no discarded first failure.
    let owner = Arc::new(());
    let weak = Arc::downgrade(&owner);
    let attempt = Ok(Ok(owner));
    assert!(
        finish_learner_setup(
            2,
            &mut LearnerEvidence {
                output: Some(fallback.join("missing")),
                ..Default::default()
            },
            attempt,
            0,
            &[]
        )
        .is_err()
    );
    assert_eq!(weak.strong_count(), 0);
}

#[tokio::test]
async fn rpc_supervisor_survives_observer_cancellation() {
    let (release, released) = oneshot::channel();
    let owned = Arc::new(());
    let weak = Arc::downgrade(&owned);
    let worker: LearnerWorker = Arc::new(tokio::sync::Mutex::new(tokio::spawn(async move {
        let keep = owned;
        released.await.map_err(|_| "release lost")?;
        drop(keep);
        Ok(())
    })));
    let observer = tokio::spawn(observe_learner_worker(worker.clone()));
    tokio::task::yield_now().await;
    observer.abort();
    let cancelled = observer.await.is_err();
    let retained = weak.strong_count() == 1;
    release.send(()).unwrap();
    let result = observe_learner_worker(worker).await;
    assert!(cancelled && retained && result.is_ok());
    assert_eq!(weak.strong_count(), 0);
}
