//! Service–actor authority over a fixture registered pair: lanes authenticated before any
//! byte, the launch ID binding, provisional P2 publication and its re-checks, the gated
//! grant-only responder, Phase 2 (`issuer-ready`, records 10–11) over a real
//! `SOCK_SEQPACKET` registration socketpair, the dual-proof join, and strict parsing.
#![forbid(unsafe_code)]

use super::*;
use crate::service::{
    launch::issuer_ready::{
        IssuerReadyProof, MAX_LEN, PUBLICATION_CLOSED, birth_id, decode_challenge, encode_ready,
        kernel::KernelChannel,
    },
    linux_test_installed::{
        clock::KernelClock,
        grants::RevokeAck,
        peer::{
            AUTH_REPLY, Sender, registered::PhaseTwo, use_time::tests::write_as_another_process,
        },
        protocol::Scope,
        session::ActorSession,
    },
};
use arxcovo_b1::net;
use rustix::{
    net::{AddressFamily, RecvFlags, SocketFlags, SocketType, socketpair, sockopt},
    process::{PidfdFlags, getgid, getpid, getuid, pidfd_open},
};
use std::{
    os::fd::{BorrowedFd, OwnedFd},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

const LAUNCH: [u8; 16] = [0x5a; 16];
const INVOCATION: [u8; 16] = [0x49; 16];
const FORGED: [u8; 16] = [0xa5; 16];
const WRITER: [u8; 16] = [10; 16];
const LIVE: DeploymentNow = (WRITER, 1, [11; 32]);
const TRANSCRIPT: [u8; 32] = [0x7a; 32];
const GENERATION: u64 = 3;

fn owner() -> (u32, u32) {
    (getuid().as_raw(), getgid().as_raw())
}

fn me() -> Sender {
    Sender {
        pid: std::process::id(),
        uid: owner().0,
        gid: owner().1,
    }
}

/// Runs inside a fixture manager check with its count and cutoff, before it answers.
type OnRevalidate = Arc<dyn Fn(usize, Instant) -> Result<()> + Send + Sync>;

/// A registered pair whose birth child is this test process.
#[derive(Clone, Default)]
struct Fixture {
    refuse_lane: Arc<AtomicBool>,
    retired: Arc<AtomicBool>,
    lanes: Arc<AtomicUsize>,
    installation: Option<[u8; 16]>,
    /// Manager checks so far; the pair is withdrawn from the `withdraw_from`-th on.
    revalidations: Arc<AtomicUsize>,
    withdraw_from: Option<usize>,
    /// Retirement kills but reports a failure.
    retire_fails: bool,
    /// Sets the opening's stop state inside the `n`-th manager check, synchronously, while
    /// that pair check is still running: no propagation sleep.
    stop_at: Option<(usize, Arc<AtomicBool>)>,
    /// The near end of the registration socketpair, handed to Phase 2 once.
    registration: Arc<Mutex<Option<OwnedFd>>>,
    /// Runs inside each manager check with its count and cutoff, before it answers.
    on_revalidate: Option<OnRevalidate>,
    /// The actor's grant read arrives in two fragments, the later one from another process.
    split_request: Option<bool>,
}

struct FixturePair<'c>(std::borrow::Cow<'c, Fixture>);

impl PairAuthority for FixturePair<'_> {
    fn facts(&self) -> PairFacts {
        PairFacts {
            owner: owner(),
            child: me(),
            child_start: 77,
            child_image: (1, 2),
            launch_id: LAUNCH,
            invocation: INVOCATION,
            boot: [2; 16],
            installation: self.0.installation.unwrap_or([1; 16]),
            supervisor_pid: me().pid + 1,
            supervisor_start: 9,
            supervisor_image: (4, 5),
            namespaces: [(6, 7), (6, 8), (6, 9), (6, 10)],
        }
    }

    fn check_lane(&mut self, socket: BorrowedFd<'_>, _: Instant) -> Result<OwnedFd> {
        self.0.lanes.fetch_add(1, Ordering::SeqCst);
        ensure!(
            !self.0.refuse_lane.load(Ordering::SeqCst),
            "fixture lane refusal"
        );
        ensure!(
            crate::service::linux_test_installed::peer::wire::peer_credentials(socket)? == me(),
            "fixture peer"
        );
        Ok(pidfd_open(getpid(), PidfdFlags::empty())?)
    }

    fn check_pidfd(&mut self, _: BorrowedFd<'_>) -> Result<()> {
        ensure!(!self.0.retired.load(Ordering::SeqCst), "retired pair");
        Ok(())
    }

    fn revalidate(&mut self, until: Instant) -> Result<()> {
        let n = self.0.revalidations.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some((at, stop)) = &self.0.stop_at
            && n == *at
        {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(hook) = &self.0.on_revalidate {
            hook(n, until)?;
        }
        ensure!(!self.0.retired.load(Ordering::SeqCst), "retired pair");
        ensure!(
            self.0.withdraw_from.is_none_or(|from| n < from),
            "fixture pair withdrawn"
        );
        Ok(())
    }

    fn retire(&mut self) -> Result<()> {
        self.0.retired.store(true, Ordering::SeqCst);
        ensure!(!self.0.retire_fails, "fixture retire failure");
        Ok(())
    }

    fn actor_pidfd(&mut self) -> Result<OwnedFd> {
        Ok(pidfd_open(getpid(), PidfdFlags::empty())?)
    }

    fn issuer_ready_channel(&mut self) -> Result<PhaseTwo> {
        let near = self
            .0
            .registration
            .lock()
            .unwrap()
            .take()
            .context("no registration channel for issuer-ready")?;
        let me = pidfd_open(getpid(), PidfdFlags::empty())?;
        Ok(PhaseTwo {
            channel: Box::new(KernelChannel::new(near, me, None)?),
            transcript: TRANSCRIPT,
            generation: GENERATION,
        })
    }
}

fn config() -> RouteConfig {
    RouteConfig {
        owner: owner(),
        installation: [1; 16],
        boot: [2; 16],
        principal: "owner".to_owned(),
        writer_epoch: WRITER,
        policy_generation: 1,
        workload_policy: [11; 32],
        service_ids: (0, 0),
    }
}

fn clock() -> Arc<PairedClock> {
    Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap())
}

fn route(base: &Path) -> ActorRoute {
    ActorRoute::bind_in(
        ListenerCustody::fixture(base, owner()).unwrap(),
        config(),
        clock(),
    )
    .unwrap()
}

fn socket(base: &Path) -> std::path::PathBuf {
    base.join("installed/service/actor.sock")
}

fn record(base: &Path) -> std::path::PathBuf {
    base.join("installed/owner-enrollment.v1")
}

/// One actor-side connection: reads the preamble and answers with `invocation`'s `Hello`
/// (or `replay`).
fn hello(
    socket: &Path,
    invocation: [u8; 16],
    replay: Option<&Frame>,
) -> Option<(UnixStream, Session, Frame)> {
    hello_scoped(socket, invocation, replay, Scope::default())
}

fn hello_scoped(
    socket: &Path,
    invocation: [u8; 16],
    replay: Option<&Frame>,
    scope: Scope,
) -> Option<(UnixStream, Session, Frame)> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut pre = [0; PREAMBLE];
    stream.read_exact(&mut pre).ok()?;
    let mut session = Session::new(Role::Actor, binding_from_preamble(&pre, invocation)).unwrap();
    let deadline = clock().sample().unwrap().release().monotonic_ms + 5_000;
    let frame = session
        .next(Verb::Hello, scope, deadline, Vec::new())
        .unwrap();
    write_frame(&mut stream, replay.unwrap_or(&frame)).unwrap();
    Some((stream, session, frame))
}

fn enrolled(stream: &mut UnixStream, session: &mut Session) -> Option<Vec<u8>> {
    let frame = read_frame(stream).ok()?;
    session
        .accept(&frame, clock().sample().unwrap().release().monotonic_ms)
        .ok()?;
    (frame.verb == Verb::Enrolled).then_some(frame.body)
}

/// Bytes the service sends on a connection that answers with `invocation`'s `Hello`.
fn bytes_after_hello(socket: &Path, invocation: [u8; 16]) -> usize {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut pre = [0; PREAMBLE];
    if stream.read_exact(&mut pre).is_err() {
        return 0;
    }
    let mut session = Session::new(Role::Actor, binding_from_preamble(&pre, invocation)).unwrap();
    let deadline = clock().sample().unwrap().release().monotonic_ms + 5_000;
    let hello = session
        .next(Verb::Hello, Scope::default(), deadline, Vec::new())
        .unwrap();
    write_frame(&mut stream, &hello).unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    PREAMBLE + rest.len()
}

fn accept(
    route: &ActorRoute,
    fixture: &Fixture,
    deployment: &dyn Fn() -> Result<DeploymentNow>,
) -> Result<()> {
    thread::scope(|scope| {
        route.accept_registered(
            scope,
            Box::new(FixturePair(std::borrow::Cow::Borrowed(fixture))),
            deployment,
            &Arc::default(),
            |_| Ok(()),
        )
    })
}

#[test]
fn a_hello_bound_to_anything_but_the_launch_id_mints_nothing() {
    if getuid().is_root() {
        return; // a root owner is never a registered actor
    }
    for invocation in [FORGED, INVOCATION] {
        let tmp = crate::service::application::tests::private_temp();
        let route = route(tmp.path());
        let path = socket(tmp.path());
        let client = thread::spawn(move || bytes_after_hello(&path, invocation));
        let fixture = Fixture::default();
        assert!(accept(&route, &fixture, &|| Ok(LIVE)).is_err());
        drop(route);
        assert_eq!(
            client.join().unwrap(),
            PREAMBLE,
            "only the preamble, no Enrolled"
        );
        assert!(!record(tmp.path()).exists(), "no enrollment record");
        assert!(
            fixture.retired.load(Ordering::SeqCst),
            "the pair is retired"
        );
    }
}

#[test]
fn an_unauthenticated_lane_gets_no_byte() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path());
    let path = socket(tmp.path());
    let client = thread::spawn(move || bytes_after_hello(&path, LAUNCH));
    let fixture = Fixture::default();
    fixture.refuse_lane.store(true, Ordering::SeqCst);
    assert!(accept(&route, &fixture, &|| Ok(LIVE)).is_err());
    drop(route);
    assert_eq!(client.join().unwrap(), 0, "no preamble");
    assert!(!record(tmp.path()).exists());
    assert!(fixture.retired.load(Ordering::SeqCst));
}

#[test]
fn a_pair_for_another_installation_is_refused_before_accepting() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path());
    let fixture = Fixture {
        installation: Some([9; 16]),
        ..Fixture::default()
    };
    let error = accept(&route, &fixture, &|| Ok(LIVE)).err().unwrap();
    assert_eq!(
        error.to_string(),
        "registered pair does not match the route"
    );
    assert_eq!(fixture.lanes.load(Ordering::SeqCst), 0);
    assert!(fixture.retired.load(Ordering::SeqCst));
}

/// What the actor saw of one full provisional session.
struct Seen {
    body: Vec<u8>,
    auth: Vec<u8>,
    after: usize,
    hello: Frame,
}

/// What the actor does to its request, authority and control lanes once its grant read is
/// answered.
type AfterGrant = Box<dyn FnOnce([&UnixStream; 3]) + Send>;

/// A full actor: request lane, authority channel, control lane, one `ARXAUTH1` request,
/// then everything until the service closes the request lane.
fn full_actor(
    socket: &Path,
    auth_request: ([u8; 33], Option<bool>),
    go: &mpsc::Receiver<()>,
    got: &mpsc::Sender<()>,
) -> Seen {
    actor_then(socket, auth_request, go, got, Box::new(|_| {}))
}

/// As [`full_actor`], running `after` on its three lanes once the grant read is answered.
fn actor_then(
    socket: &Path,
    (auth_request, split): ([u8; 33], Option<bool>),
    go: &mpsc::Receiver<()>,
    got: &mpsc::Sender<()>,
    after: AfterGrant,
) -> Seen {
    let (mut stream, mut session, greeting) = hello(socket, LAUNCH, None).unwrap();
    let body = enrolled(&mut stream, &mut session).expect("Enrolled");
    let mut authority = UnixStream::connect(socket).unwrap();
    authority
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (mut control, mut lane, _) = hello(socket, LAUNCH, None).unwrap();
    let again = enrolled(&mut control, &mut lane).expect("control Enrolled");
    assert_eq!(
        again, body,
        "the control lane is enrolled into the same session"
    );
    go.recv().unwrap();
    // A closed channel may refuse the write; the actor then reads nothing.
    let (first, rest) = auth_request.split_at(split.map_or(33, |_| 17));
    let _ = authority.write_all(first);
    if split == Some(true) {
        write_as_another_process(&authority, rest);
    } else {
        let _ = authority.write_all(rest);
    }
    let mut auth = Vec::new();
    let _ = (&authority)
        .take(u64::try_from(AUTH_REPLY).unwrap())
        .read_to_end(&mut auth);
    // The Hello timeout only bounds the handshake. Keep all three lanes alive until
    // supervisor shutdown, with a separate guard against a stuck fixture.
    stream
        .set_read_timeout(Some(Duration::from_mins(1)))
        .unwrap();
    got.send(()).unwrap();
    after([&stream, &authority, &control]);
    let mut rest = Vec::new();
    if let Err(error) = stream.read_to_end(&mut rest) {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset, "{error}");
    }
    Seen {
        body,
        auth,
        after: rest.len(),
        hello: greeting,
    }
}

fn grant_request(verb: u8) -> [u8; 33] {
    let mut request = [0; 33];
    request[0] = verb;
    request[1..17].fill(0x3c);
    request
}

/// Runs one full provisional session whose pair has no registration channel: Phase 2
/// refuses and retires it.
fn provisional(base: &Path, auth_request: [u8; 33]) -> (Seen, Vec<u8>, Fixture) {
    let fixture = Fixture::default();
    let (seen, record, refused) =
        provisional_with(base, auth_request, &fixture, &Arc::default(), || {});
    assert!(!refused.contains("cleanup failed"), "{refused}");
    (seen, record, fixture)
}

/// Runs one full provisional session over `fixture` inside `accept_registered`: `during`
/// runs after publication and before the actor's grant read, then Phase 2 is refused (the
/// fixture pair has no registration channel) and retires the session.
/// Returns what the actor saw, the record and the refusal with its cleanup chain.
fn provisional_with(
    base: &Path,
    auth_request: [u8; 33],
    fixture: &Fixture,
    stop: &Arc<AtomicBool>,
    during: impl FnOnce(),
) -> (Seen, Vec<u8>, String) {
    let route = route(base);
    let path = socket(base);
    let (tx, rx) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let auth_request = (auth_request, fixture.split_request);
    let actor = thread::spawn(move || full_actor(&path, auth_request, &wait, &tx));
    let refused = thread::scope(|scope| {
        route.accept_registered(
            scope,
            Box::new(FixturePair(std::borrow::Cow::Borrowed(fixture))),
            &|| Ok(LIVE),
            stop,
            |mut session| {
                assert_eq!(
                    fixture.lanes.load(Ordering::SeqCst),
                    3,
                    "every lane authenticated"
                );
                during();
                go.send(()).unwrap();
                rx.recv_timeout(Duration::from_secs(10)).unwrap();
                route
                    .issuer_ready(&mut session, &|| Ok(LIVE), stop)
                    .map(drop)
            },
        )
    })
    .err()
    .unwrap();
    let refused = format!("{refused:#}");
    assert!(refused.contains("no registration channel"), "{refused}");
    assert!(
        fixture.retired.load(Ordering::SeqCst),
        "a refused issuer-ready retires the pair"
    );
    let record = std::fs::read(record(base)).unwrap();
    drop(route);
    (actor.join().unwrap(), record, refused)
}

#[test]
fn a_registered_actor_is_published_provisionally_and_never_joined() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let (seen, record, _) = provisional(tmp.path(), grant_request(1));
    assert_eq!(record.len(), 364, "owner-enrollment.v1");
    let (epoch, installation, principal) = decode_enrolled(&seen.body).unwrap();
    assert!(epoch & 1 == 1 && installation == [1; 16] && principal == "owner");
    assert_eq!(seen.auth.len(), AUTH_REPLY);
    assert_eq!(&seen.auth[..9], b"ARXAUTH1\x01");
    assert_eq!(
        &seen.auth[9..25],
        &[0x3c; 16],
        "the reply echoes the challenge"
    );
    let payload = &seen.auth[25..];
    assert_eq!(&payload[48..64], &INVOCATION, "the manager invocation");
    assert_eq!(
        &payload[64..80],
        &LAUNCH,
        "the registered launch ID, not the invocation"
    );
    assert_eq!(&payload[32..48], &WRITER, "the P1 writer epoch");
    assert_eq!(&payload[112..120], &1u64.to_le_bytes(), "policy generation");
    assert_eq!(&payload[120..], &[11; 32], "workload policy");
    assert_eq!(
        seen.after, 0,
        "no grant, heartbeat or request after the refused issuer-ready"
    );
}

#[test]
fn the_responder_serves_only_exact_grant_reads() {
    if getuid().is_root() {
        return;
    }
    let mut with_argument = grant_request(1);
    with_argument[20] = 1;
    for request in [grant_request(2), grant_request(9), with_argument] {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture::default();
        let (seen, _, refused) =
            provisional_with(tmp.path(), request, &fixture, &Arc::default(), || {});
        assert!(seen.auth.is_empty(), "the channel closes: {:?}", request[0]);
        assert!(
            refused.contains("grant responder") && refused.contains("not an exact grant read"),
            "the worker's refusal is returned: {refused}"
        );
    }
}

#[test]
fn a_grant_read_finished_by_another_process_gets_no_grant() {
    if getuid().is_root() {
        return;
    }
    for foreign in [false, true] {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture {
            split_request: Some(foreign),
            ..Fixture::default()
        };
        let (seen, _, refused) = provisional_with(
            tmp.path(),
            grant_request(1),
            &fixture,
            &Arc::default(),
            || {},
        );
        assert_eq!(seen.auth.len(), if foreign { 0 } else { AUTH_REPLY });
        assert_eq!(
            refused.contains("grant responder") && refused.contains("span sender"),
            foreign,
            "{refused}"
        );
    }
}

/// Fix 1/3 #1: the grant worker revalidates the live pair at receipt and again before
/// queueing; a withdrawal at either point sends nothing and is returned by the join.
#[test]
fn a_pair_withdrawn_at_receipt_or_before_queueing_gets_no_grant() {
    if getuid().is_root() {
        return;
    }
    // Three publication checks, then receipt (4th) and before queueing (5th).
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    let (seen, _, refused) = provisional_with(
        tmp.path(),
        grant_request(1),
        &fixture,
        &Arc::default(),
        || {},
    );
    assert_eq!(seen.auth.len(), AUTH_REPLY, "{refused}");
    assert_eq!(fixture.revalidations.load(Ordering::SeqCst), 5);
    assert!(!refused.contains("cleanup failed"), "{refused}");
    for (from, at) in [(4, "at receipt"), (5, "before queueing")] {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture {
            withdraw_from: Some(from),
            ..Fixture::default()
        };
        let (seen, _, refused) = provisional_with(
            tmp.path(),
            grant_request(1),
            &fixture,
            &Arc::default(),
            || {},
        );
        assert!(seen.auth.is_empty(), "no grant {at}");
        assert!(
            refused.contains(at) && refused.contains("fixture pair withdrawn"),
            "{at}: {refused}"
        );
    }
}

/// Fix 1/3 #1, Fix 3/3 R1 #1: the opening's stop reaches an idle grant worker, which ends
/// without serving a later read. The stop is set immediately before the actor's request,
/// with no propagation sleep: the worker shares the original stop state, and a wait woken
/// by the request re-reads it, so the end is clean and no pair check runs.
#[test]
fn a_stop_while_idle_ends_the_grant_worker() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, _, refused) =
        provisional_with(tmp.path(), grant_request(1), &fixture, &stop, || {
            stop.store(true, Ordering::SeqCst);
        });
    assert!(seen.auth.is_empty(), "no grant after the stop");
    assert_eq!(
        fixture.revalidations.load(Ordering::SeqCst),
        3,
        "only the three publication checks: the request never reached a grant check"
    );
    assert!(
        !refused.contains("cleanup failed"),
        "a clean end: {refused}"
    );
}

/// Fix 3/3 R1 #1: a stop set *during* the grant pair check at receipt, or during the final
/// pair check before queueing, is seen by that same boundary's stop re-read with no relay
/// or propagation delay. The fixture sets the original stop state synchronously inside
/// the manager check, so a copied or relayed flag would still read false and the reply
/// would be queued; the shared state refuses it.
#[test]
fn a_stop_during_a_grant_pair_check_queues_no_reply() {
    if getuid().is_root() {
        return;
    }
    // Three publication checks, then receipt (4th) and the final pair check (5th).
    for (at, point) in [(4, "at receipt"), (5, "before queueing")] {
        let tmp = crate::service::application::tests::private_temp();
        let stop = Arc::new(AtomicBool::new(false));
        let fixture = Fixture {
            stop_at: Some((at, Arc::clone(&stop))),
            ..Fixture::default()
        };
        let (seen, _, refused) =
            provisional_with(tmp.path(), grant_request(1), &fixture, &stop, || {});
        assert!(stop.load(Ordering::SeqCst), "the hook ran ({point})");
        assert!(seen.auth.is_empty(), "no reply queued after a stop {point}");
        assert_eq!(
            fixture.revalidations.load(Ordering::SeqCst),
            at,
            "no further pair check after the stop ({point})"
        );
        assert!(
            refused.contains(point) && refused.contains("grant responder stopped"),
            "{point}: {refused}"
        );
    }
}

/// Fix 1/3 #7: a failing pair retirement is returned with the refusal on every path.
#[test]
fn a_failing_pair_retirement_is_reported() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path());
    let fixture = Fixture {
        installation: Some([9; 16]),
        retire_fails: true,
        ..Fixture::default()
    };
    let error = format!(
        "{:#}",
        accept(&route, &fixture, &|| Ok(LIVE)).err().unwrap()
    );
    assert!(
        error.contains("does not match the route") && error.contains("fixture retire failure"),
        "{error}"
    );
    drop(route);
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture {
        retire_fails: true,
        ..Fixture::default()
    };
    let (_, _, refused) = provisional_with(
        tmp.path(),
        grant_request(1),
        &fixture,
        &Arc::default(),
        || {},
    );
    assert!(refused.contains("fixture retire failure"), "{refused}");
}

/// Fix 1/3 #5: a `Hello` carrying any scope enrolls nothing.
#[test]
fn a_scoped_hello_is_refused() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path());
    let path = socket(tmp.path());
    let actor = thread::spawn(move || {
        let scope = Scope {
            attempt: 1,
            ..Scope::default()
        };
        let (mut stream, mut session, _) = hello_scoped(&path, LAUNCH, None, scope)?;
        enrolled(&mut stream, &mut session)
    });
    let fixture = Fixture::default();
    let error = accept(&route, &fixture, &|| Ok(LIVE)).err().unwrap();
    assert!(
        format!("{error:#}").contains("Hello carries a scope"),
        "{error:#}"
    );
    drop(route);
    assert_eq!(actor.join().unwrap(), None, "no Enrolled");
    assert!(!record(tmp.path()).exists());
    assert!(fixture.retired.load(Ordering::SeqCst));
}

#[test]
fn a_changed_deployment_stops_publication_at_every_point() {
    if getuid().is_root() {
        return;
    }
    // The n-th live deployment read reports another writer epoch.
    for changed_at in 0..3 {
        let tmp = crate::service::application::tests::private_temp();
        let route = route(tmp.path());
        let path = socket(tmp.path());
        let actor = thread::spawn(move || {
            let (mut stream, mut session, _) = hello(&path, LAUNCH, None)?;
            let body = enrolled(&mut stream, &mut session);
            let control = body.as_ref().and_then(|_| {
                let _authority = UnixStream::connect(&path).ok()?;
                let (mut control, mut lane, _) = hello(&path, LAUNCH, None)?;
                enrolled(&mut control, &mut lane)
            });
            Some((body.is_some(), control.is_some()))
        });
        let reads = Mutex::new(0);
        let deployment = || -> Result<DeploymentNow> {
            let mut n = reads.lock().unwrap();
            *n += 1;
            Ok(if *n > changed_at {
                ([0xfe; 16], 1, [11; 32])
            } else {
                LIVE
            })
        };
        let fixture = Fixture::default();
        let error = accept(&route, &fixture, &deployment).err().unwrap();
        assert!(error.to_string().contains("writer epoch"), "{error}");
        drop(route);
        let (first, second) = actor.join().unwrap().unwrap_or((false, false));
        assert!(!second, "no control Enrolled ({changed_at})");
        assert_eq!(
            first,
            changed_at >= 2,
            "request Enrolled only before the change"
        );
        assert_eq!(
            record(tmp.path()).exists(),
            changed_at >= 1,
            "the record only after the first check"
        );
        assert!(fixture.retired.load(Ordering::SeqCst));
    }
}

#[test]
fn a_restarted_service_refuses_the_old_actor() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let (old, first, _) = provisional(tmp.path(), grant_request(1));
    let route = route(tmp.path());
    let path = socket(tmp.path());
    let replay = old.hello.clone();
    let actor = thread::spawn(move || {
        let (mut stream, mut session, _) = hello(&path, LAUNCH, Some(&replay)).unwrap();
        enrolled(&mut stream, &mut session)
    });
    assert!(accept(&route, &Fixture::default(), &|| Ok(LIVE)).is_err());
    drop(route);
    assert_eq!(
        actor.join().unwrap(),
        None,
        "the old actor gets no Enrolled"
    );
    let unchanged = std::fs::read(record(tmp.path())).unwrap();
    assert_eq!(unchanged, first, "a refused actor rewrites nothing");
}

#[test]
fn accept_is_bounded_when_no_actor_connects() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path());
    let t = Instant::now();
    assert!(
        route
            .next_connection(
                Instant::now() + Duration::from_millis(200),
                &AtomicBool::new(false)
            )
            .is_err()
    );
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "accept waited past its deadline"
    );
    assert!(ACCEPT_DEADLINE <= Duration::from_secs(30));
    assert!(PROVISIONAL <= Duration::from_secs(10));
}

#[test]
fn cancelled_open_retires_its_listener_without_enrolling() {
    let tmp = crate::service::application::tests::private_temp();
    let ids = owner();
    let mut custody = ListenerCustody::fixture(tmp.path(), ids).unwrap();
    let listener = custody.bind().unwrap();
    let mut route = ActorRoute {
        listener: Some(listener),
        custody: Arc::new(Mutex::new(custody)),
        cfg: config(),
        clock: clock(),
    };
    let fixture = Fixture::default();
    let result = thread::scope(|scope| {
        route.accept_registered(
            scope,
            Box::new(FixturePair(std::borrow::Cow::Borrowed(&fixture))),
            &|| Ok(LIVE),
            &Arc::new(AtomicBool::new(true)),
            |_| Ok(()),
        )
    });
    if !getuid().is_root() {
        assert!(result.is_err_and(|error| error.to_string() == "TEST open cancelled"));
    }
    assert!(!record(tmp.path()).exists());
    assert!(fixture.retired.load(Ordering::SeqCst));
    route.retire().unwrap();
    assert!(!socket(tmp.path()).exists());
}

#[test]
fn enrolled_body_is_bounded_and_nonzero() {
    let mut body = 7u64.to_le_bytes().to_vec();
    body.extend_from_slice(&[1; 16]);
    body.extend_from_slice(b"owner");
    assert_eq!(
        decode_enrolled(&body).unwrap(),
        (7, [1; 16], "owner".to_owned())
    );
    assert!(decode_enrolled(&body[..24]).is_err(), "no principal");
    let mut zero = body.clone();
    zero[..8].fill(0);
    assert!(decode_enrolled(&zero).is_err(), "zero epoch");
    let mut long = body;
    long.extend_from_slice(&[b'a'; 300]);
    assert!(decode_enrolled(&long).is_err(), "principal bound");
}

#[test]
fn revoke_ack_decode_is_strict() {
    let mut body = 9u64.to_le_bytes().to_vec();
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&[3; 16]);
    body.push(2);
    let ack = RevokeAck::decode(&body).unwrap();
    assert_eq!((ack.epoch, ack.effects.len()), (9, 1));
    assert!(
        RevokeAck::decode(&body[..body.len() - 1]).is_none(),
        "truncated"
    );
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(RevokeAck::decode(&trailing).is_none(), "trailing");
    let mut unknown = body;
    *unknown.last_mut().unwrap() = 3;
    assert!(RevokeAck::decode(&unknown).is_none(), "unknown report");
}

/// Gives `fixture` a registration socketpair; returns the actor's far end.
fn registration_pair(fixture: &Fixture) -> OwnedFd {
    let (near, far) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    for end in [&near, &far] {
        sockopt::set_socket_passcred(end, true).unwrap();
    }
    sockopt::set_socket_timeout(&far, sockopt::Timeout::Recv, Some(Duration::from_secs(10)))
        .unwrap();
    *fixture.registration.lock().unwrap() = Some(near);
    far
}

/// The actor's far end: receives record 10 and returns it.
fn receive_ten(far: &OwnedFd) -> Vec<u8> {
    net::receive(far, MAX_LEN, 0, RecvFlags::empty())
        .unwrap()
        .bytes
}

fn ready_for(ten: &[u8]) -> Vec<u8> {
    encode_ready(&decode_challenge(ten).unwrap(), ten)
}

/// One full provisional session (its grant read already served) over a fixture pair with
/// a registration channel.
struct Open<'c> {
    route: ActorRoute,
    session: ProvisionalSession<'c>,
    lanes: thread::JoinHandle<Seen>,
}

fn open_provisional<'c>(
    scope: &'c thread::Scope<'c, '_>,
    base: &Path,
    fixture: &'c Fixture,
) -> Open<'c> {
    open_provisional_then(scope, base, fixture, Box::new(|_| {}))
}

/// As [`open_provisional`], the actor running `after` on its lanes after its grant read.
fn open_provisional_then<'c>(
    scope: &'c thread::Scope<'c, '_>,
    base: &Path,
    fixture: &'c Fixture,
    after: AfterGrant,
) -> Open<'c> {
    open_pair(
        scope,
        base,
        FixturePair(std::borrow::Cow::Borrowed(fixture)),
        after,
    )
}

fn open_pair<'c>(
    scope: impl ResponderScope<'c>,
    base: &Path,
    pair: FixturePair<'c>,
    after: AfterGrant,
) -> Open<'c> {
    let route = route(base);
    let path = socket(base);
    let (tx, rx) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let lanes =
        thread::spawn(move || actor_then(&path, (grant_request(1), None), &wait, &tx, after));
    let session = route
        .accept_registered(scope, Box::new(pair), &|| Ok(LIVE), &Arc::default(), Ok)
        .unwrap();
    go.send(()).unwrap();
    // The grant-only responder served the actor's issuer-open read before record 10.
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    Open {
        route,
        session,
        lanes,
    }
}

impl Open<'_> {
    fn issuer_ready(
        &mut self,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
    ) -> Result<IssuerReadyProof> {
        self.route.issuer_ready(&mut self.session, deployment, stop)
    }

    /// Ends the session and returns what its lanes saw afterwards.
    fn close(self) -> Seen {
        drop(self.session);
        drop(self.route);
        self.lanes.join().unwrap()
    }
}

#[test]
fn issuer_ready_binds_this_provisional_session_and_the_join_spends_it_with_p3() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    let far = registration_pair(&fixture);
    thread::scope(|scope| {
        let mut open = open_provisional(scope, tmp.path(), &fixture);
        let (published, epoch_bound) = (open.session.record, open.session.epoch);
        let actor = thread::spawn(move || {
            let ten = receive_ten(&far);
            net::send(&far, &ready_for(&ten), &[]).unwrap();
            (ten, far)
        });
        let started = crate::service::launch::issuer_ready::kernel::monotonic_ms().unwrap();
        let proof = open
            .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
            .unwrap();
        let (ten, far) = actor.join().unwrap();
        let b = *proof.bound();
        assert_eq!(
            decode_challenge(&ten).unwrap(),
            b,
            "record 10 binds the proof"
        );
        assert_ne!(b.challenge, [0; 32]);
        let s = b.session;
        assert_eq!((s.transcript, s.generation), (TRANSCRIPT, GENERATION));
        assert_eq!(s.service.id, INVOCATION, "the manager invocation");
        assert_eq!(s.actor.id, LAUNCH, "the registered launch ID");
        assert_eq!(s.service.birth, birth_id(me().pid + 1, 9));
        assert_eq!(s.actor.birth, birth_id(me().pid, 77));
        assert_eq!(
            (s.enrollment, s.issuer_epoch, s.writer_epoch),
            (published.enrollment, published.issuer_epoch, WRITER)
        );
        assert_eq!(s.enrolled_epoch, epoch_bound);
        assert!(b.cutoff_ms > started && b.cutoff_ms <= started + 5_000 + 1_000);
        assert!(
            !fixture.retired.load(Ordering::SeqCst),
            "a proof retires nothing"
        );

        let Open {
            route,
            session,
            lanes,
        } = open;
        let record_bytes = std::fs::read(record(tmp.path())).unwrap();
        let joined = route
            .join(
                session,
                proof,
                &|| Ok(LIVE),
                &AtomicBool::new(false),
                |joined| {
                    // P3 sees the assembled, unpublished session and its published P2 facts.
                    assert_eq!(joined.readiness().unwrap(), s);
                    assert_eq!(&joined.enrollment_record().unwrap()[..], &record_bytes[..]);
                    assert_eq!(*joined.grant().unwrap(), published.grant());
                    assert_eq!(joined.registered().unwrap().launch_id, LAUNCH);
                    assert_eq!(joined.owner().unwrap(), owner());
                    assert_eq!(
                        joined.enrolled().unwrap(),
                        ([1; 16], "owner".to_owned()),
                        "the Enrolled body both lanes received"
                    );
                    assert_eq!(joined.stage().unwrap(), ([1; 16], "owner"));
                    assert_eq!((joined.epoch(), joined.invocation()), (epoch_bound, LAUNCH));
                    assert!(
                        !fixture.retired.load(Ordering::SeqCst),
                        "P3 runs before the pair moves"
                    );
                    Witnessed::of(joined, 7_u8)
                },
            )
            .unwrap();
        assert_eq!(joined.witness, 7);
        assert!(
            !fixture.retired.load(Ordering::SeqCst),
            "the joined session owns the live pair"
        );
        drop(joined.session);
        assert!(
            fixture.retired.load(Ordering::SeqCst),
            "dropping the joined session retires its pair"
        );
        drop(route);
        let seen = lanes.join().unwrap();
        assert_eq!(decode_enrolled(&seen.body).unwrap().0, epoch_bound);
        assert_eq!(
            seen.after, 0,
            "no request, grant or heartbeat from an unpublished join"
        );
        assert!(
            matches!(
                net::receive(&far, MAX_LEN, 0, RecvFlags::empty()),
                Err(net::RecvError::Eof)
            ),
            "no second record 10, then the channel closes"
        );
    });
}

#[test]
fn an_unsolicited_registration_record_before_10_retires() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    let far = registration_pair(&fixture);
    net::send(&far, b"early record", &[]).unwrap();
    thread::scope(|scope| {
        let mut open = open_provisional(scope, tmp.path(), &fixture);
        let error = open
            .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
            .unwrap_err();
        assert!(error.to_string().contains("unsolicited"), "{error:#}");
        assert!(fixture.retired.load(Ordering::SeqCst));
        let again = open
            .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
            .unwrap_err();
        assert_eq!(again.to_string(), "issuer-ready is one-shot");
        assert_eq!(open.close().after, 0);
        // The supervisor closed with the early record unread. Linux can report
        // ECONNRESET instead of EOF. Any packet or a still-open socket fails.
        assert!(
            matches!(
                net::receive(&far, MAX_LEN, 0, RecvFlags::DONTWAIT),
                Err(net::RecvError::Eof | net::RecvError::Os(rustix::io::Errno::CONNRESET))
            ),
            "no record 10"
        );
    });
}

/// Runs Phase 2 against a far end that answers record 10 with `reply`; returns the
/// refusal and whether the pair was retired.
///
/// The pair's next manager check after record 10 (the recheck after record 11) waits until
/// `reply` has returned, so a refusal never depends on how fast a second record or a hangup
/// follows the first.
fn refused_with(
    reply: impl FnOnce(&OwnedFd, &[u8]) + Send + 'static,
    deployment: &dyn Fn() -> Result<DeploymentNow>,
    stop: &Arc<AtomicBool>,
) -> (String, bool) {
    let tmp = crate::service::application::tests::private_temp();
    let armed = Arc::new(AtomicBool::new(false));
    let (replied, settled) = mpsc::channel();
    let settled = Mutex::new(settled);
    let gate = Arc::clone(&armed);
    let fixture = Fixture {
        on_revalidate: Some(Arc::new(move |_, _| {
            if gate.swap(false, Ordering::SeqCst) {
                settled
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .context("the reply never settled")?;
            }
            Ok(())
        })),
        ..Fixture::default()
    };
    let far = registration_pair(&fixture);
    thread::scope(|scope| {
        let mut open = open_provisional(scope, tmp.path(), &fixture);
        let actor = thread::spawn(move || {
            let ten = receive_ten(&far);
            armed.store(true, Ordering::SeqCst);
            reply(&far, &ten);
            replied.send(()).unwrap();
            far
        });
        let error = open.issuer_ready(deployment, stop).unwrap_err();
        let far = actor.join().unwrap();
        let retired = fixture.retired.load(Ordering::SeqCst);
        assert_eq!(open.close().after, 0, "nothing after the refusal");
        drop(far);
        (format!("{error:#}"), retired)
    })
}

#[test]
fn a_duplicate_record_11_or_one_with_rights_retires() {
    if getuid().is_root() {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (error, retired) = refused_with(
        |far, ten| {
            let eleven = ready_for(ten);
            net::send(far, &eleven, &[]).unwrap();
            net::send(far, &eleven, &[]).unwrap();
        },
        &|| Ok(LIVE),
        &stop,
    );
    assert!(error.contains("record after 11"), "{error}");
    assert!(retired);
    let (error, retired) = refused_with(
        |far, ten| {
            let file = std::fs::File::open("/proc/self/exe").unwrap();
            net::send(far, &ready_for(ten), &[file.as_fd()]).unwrap();
        },
        &|| Ok(LIVE),
        &stop,
    );
    assert!(error.contains("issuer-ready record"), "SCM_RIGHTS: {error}");
    assert!(retired);
    let (error, retired) = refused_with(
        |far, ten| {
            let mut eleven = ready_for(ten);
            eleven[20] ^= 1;
            net::send(far, &eleven, &[]).unwrap();
        },
        &|| Ok(LIVE),
        &stop,
    );
    assert!(error.contains("record 11 binding"), "{error}");
    assert!(retired);
}

#[test]
fn cancellation_or_a_p1_change_during_phase_two_retires() {
    if getuid().is_root() {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let cancel = Arc::clone(&stop);
    let (error, retired) = refused_with(
        move |far, ten| {
            cancel.store(true, Ordering::SeqCst);
            net::send(far, &ready_for(ten), &[]).unwrap();
        },
        &|| Ok(LIVE),
        &stop,
    );
    assert!(error.contains("cancelled"), "{error}");
    assert!(retired);

    let changed = Arc::new(AtomicBool::new(false));
    let change = Arc::clone(&changed);
    let deployment = move || -> Result<DeploymentNow> {
        Ok(if changed.load(Ordering::SeqCst) {
            ([0xfe; 16], 1, [11; 32])
        } else {
            LIVE
        })
    };
    let (error, retired) = refused_with(
        move |far, ten| {
            change.store(true, Ordering::SeqCst);
            net::send(far, &ready_for(ten), &[]).unwrap();
        },
        &deployment,
        &Arc::new(AtomicBool::new(false)),
    );
    assert!(error.contains("writer epoch"), "{error}");
    assert!(retired);
}

#[test]
fn a_paused_actor_retires_at_the_bounded_cutoff() {
    if getuid().is_root() {
        return;
    }
    let started = Instant::now();
    let (error, retired) = refused_with(|_, _| {}, &|| Ok(LIVE), &Arc::default());
    assert!(error.contains("issuer-ready"), "{error}");
    assert!(retired);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "Phase 2 waited past its cutoff"
    );
}

/// Phase 2 to a proof over a far end that answers once; returns the far end.
fn proven<'c>(
    scope: &'c thread::Scope<'c, '_>,
    fixture: &'c Fixture,
    base: &Path,
) -> (Open<'c>, IssuerReadyProof, OwnedFd) {
    proven_then(scope, fixture, base, Box::new(|_| {}), None)
}

/// As [`proven`], the actor running `after` on its lanes after its grant read, and the
/// provisional window (and so the proof's cutoff) shortened to `window`.
fn proven_then<'c>(
    scope: &'c thread::Scope<'c, '_>,
    fixture: &'c Fixture,
    base: &Path,
    after: AfterGrant,
    window: Option<Duration>,
) -> (Open<'c>, IssuerReadyProof, OwnedFd) {
    let far = registration_pair(fixture);
    let mut open = open_provisional_then(scope, base, fixture, after);
    if let Some(window) = window {
        open.session.until = Instant::now() + window;
    }
    let actor = thread::spawn(move || {
        let ten = receive_ten(&far);
        net::send(&far, &ready_for(&ten), &[]).unwrap();
        far
    });
    let proof = open
        .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
        .unwrap();
    (open, proof, actor.join().unwrap())
}

#[test]
fn missing_registration_still_consumes_the_one_shot() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let mut open = open_provisional(scope, tmp.path(), &fixture);
        let stop = AtomicBool::new(false);
        let first = open.issuer_ready(&|| Ok(LIVE), &stop).unwrap_err();
        assert_eq!(
            first.to_string(),
            "no registration channel for issuer-ready"
        );
        assert!(fixture.retired.load(Ordering::SeqCst));
        let again = open.issuer_ready(&|| Ok(LIVE), &stop).unwrap_err();
        assert_eq!(again.to_string(), "issuer-ready is one-shot");
        assert_eq!(open.close().after, 0);
    });
}

#[test]
fn issuer_ready_is_one_shot() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let (mut open, _proof, far) = proven(scope, &fixture, tmp.path());
        let again = open
            .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
            .unwrap_err();
        assert_eq!(again.to_string(), "issuer-ready is one-shot");
        assert!(
            fixture.retired.load(Ordering::SeqCst),
            "a second run retires"
        );
        assert_eq!(open.close().after, 0);
        assert!(
            matches!(
                net::receive(&far, MAX_LEN, 0, RecvFlags::empty()),
                Err(net::RecvError::Eof)
            ),
            "no second record 10"
        );
    });
}

#[test]
fn stray_data_or_hangup_after_the_ack_fails_the_join_and_retires() {
    if getuid().is_root() {
        return;
    }
    for stray in [true, false] {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture::default();
        thread::scope(|scope| {
            let (open, proof, far) = proven(scope, &fixture, tmp.path());
            if stray {
                net::send(&far, b"stray", &[]).unwrap();
            } else {
                drop(far);
            }
            let refused = open
                .route
                .join(
                    open.session,
                    proof,
                    &|| Ok(LIVE),
                    &AtomicBool::new(false),
                    |s| Witnessed::of(s, ()),
                )
                .err()
                .unwrap();
            assert!(
                format!("{refused:#}").contains("record after 11"),
                "{stray}: {refused:#}"
            );
            assert!(fixture.retired.load(Ordering::SeqCst));
            drop(open.route);
            assert_eq!(open.lanes.join().unwrap().after, 0);
        });
    }
}

/// One part of the provisional session the actor loses while the pair and the registration
/// socket stay live.
#[derive(Clone, Copy, Debug)]
enum Loss {
    Request,
    Authority,
    Control,
    /// A refused grant request: the responder's failure latch trips.
    RefusedGrant,
}

impl Loss {
    const ALL: [Self; 4] = [
        Self::Request,
        Self::Authority,
        Self::Control,
        Self::RefusedGrant,
    ];

    fn refusal(self) -> &'static str {
        match self {
            Self::Request => "request lane lost",
            Self::Control => "control lane lost",
            Self::Authority | Self::RefusedGrant => "grant responder lost",
        }
    }

    /// After its grant read the actor waits for `cue`, loses this part and then reports
    /// `lost`, once the supervisor can observe the loss.
    fn after(self, cue: mpsc::Receiver<()>, lost: mpsc::Sender<()>) -> AfterGrant {
        Box::new(move |[request, authority, control]| {
            cue.recv_timeout(Duration::from_secs(10)).unwrap();
            match self {
                Self::Request => request.shutdown(std::net::Shutdown::Both).unwrap(),
                Self::Authority => authority.shutdown(std::net::Shutdown::Both).unwrap(),
                Self::Control => control.shutdown(std::net::Shutdown::Both).unwrap(),
                Self::RefusedGrant => {
                    let mut channel = authority;
                    channel.write_all(&grant_request(9)).unwrap();
                    // The responder trips its latch before it shuts the channel down.
                    let mut rest = Vec::new();
                    let _ = channel.read_to_end(&mut rest);
                }
            }
            lost.send(()).unwrap();
        })
    }
}

/// Fix 1/3 #1: with the pair and the registration socket live, losing any one lane or the
/// grant responder while record 11 is in flight refuses the proof (never minted) and
/// retires the provisional session.
#[test]
fn a_lane_or_the_responder_lost_before_the_proof_refuses_it() {
    if getuid().is_root() {
        return;
    }
    for loss in Loss::ALL {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture::default();
        let far = registration_pair(&fixture);
        let (cue, wait) = mpsc::channel();
        let (lost, gone) = mpsc::channel();
        thread::scope(|scope| {
            let mut open =
                open_provisional_then(scope, tmp.path(), &fixture, loss.after(wait, lost));
            let actor = thread::spawn(move || {
                let ten = receive_ten(&far);
                cue.send(()).unwrap();
                gone.recv_timeout(Duration::from_secs(10)).unwrap();
                net::send(&far, &ready_for(&ten), &[]).unwrap();
                far
            });
            let error = open
                .issuer_ready(&|| Ok(LIVE), &AtomicBool::new(false))
                .unwrap_err();
            let far = actor.join().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains(loss.refusal()), "{loss:?}: {error}");
            assert!(!error.contains(PUBLICATION_CLOSED), "{loss:?}: {error}");
            assert!(fixture.retired.load(Ordering::SeqCst), "{loss:?} retires");
            assert!(open.session.ready.is_none(), "{loss:?}: no bound session");
            assert_eq!(open.close().after, 0, "{loss:?}: nothing after the refusal");
            drop(far);
        });
    }
}

/// Fix 1/3 #1: a proof does not outlive its provisional session. Losing any one lane or the
/// grant responder after the proof was minted, with the pair and the registration socket
/// still live, is an invalid proof at the join (never `PUBLICATION_CLOSED`) and retires.
#[test]
fn a_lane_or_the_responder_lost_after_the_proof_fails_the_join() {
    if getuid().is_root() {
        return;
    }
    for loss in Loss::ALL {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture::default();
        let (cue, wait) = mpsc::channel();
        let (lost, gone) = mpsc::channel();
        thread::scope(|scope| {
            let (open, proof, far) =
                proven_then(scope, &fixture, tmp.path(), loss.after(wait, lost), None);
            assert!(!fixture.retired.load(Ordering::SeqCst), "{loss:?}: minted");
            cue.send(()).unwrap();
            gone.recv_timeout(Duration::from_secs(10)).unwrap();
            let refused = format!(
                "{:#}",
                open.route
                    .join(
                        open.session,
                        proof,
                        &|| Ok(LIVE),
                        &AtomicBool::new(false),
                        |s| Witnessed::of(s, ())
                    )
                    .err()
                    .unwrap()
            );
            assert!(refused.contains(loss.refusal()), "{loss:?}: {refused}");
            assert!(!refused.contains(PUBLICATION_CLOSED), "{loss:?}: {refused}");
            assert!(fixture.retired.load(Ordering::SeqCst), "{loss:?} retires");
            drop(open.route);
            assert_eq!(open.lanes.join().unwrap().after, 0, "{loss:?}");
            drop(far);
        });
    }
}

/// Fix 1/3 #3: the join's manager wait is bounded by the proof's cutoff, and what changes
/// during it is an invalid proof, never `PUBLICATION_CLOSED`: the cutoff passing while the manager
/// is slow, or a duplicate record 11 queued meanwhile.
#[test]
fn what_changes_during_the_join_revalidation_is_an_invalid_proof() {
    if getuid().is_root() {
        return;
    }
    for expire in [true, false] {
        let tmp = crate::service::application::tests::private_temp();
        let armed = Arc::new(AtomicBool::new(false));
        let bounded: Arc<Mutex<Option<Instant>>> = Arc::default();
        let stray: Arc<Mutex<Option<OwnedFd>>> = Arc::default();
        let (gate, seen, duplicate) =
            (Arc::clone(&armed), Arc::clone(&bounded), Arc::clone(&stray));
        let fixture = Fixture {
            on_revalidate: Some(Arc::new(move |_, until| {
                if gate.swap(false, Ordering::SeqCst) {
                    *seen.lock().unwrap() = Some(until);
                    if expire {
                        // A manager that answers only after the cutoff.
                        thread::sleep(
                            until.saturating_duration_since(Instant::now())
                                + Duration::from_millis(20),
                        );
                    } else {
                        let far = duplicate.lock().unwrap();
                        let far = far.as_ref().context("registration far end")?;
                        net::send(far, b"duplicate record 11", &[])?;
                    }
                }
                Ok(())
            })),
            ..Fixture::default()
        };
        let window = expire.then_some(Duration::from_millis(1_500));
        thread::scope(|scope| {
            let (open, proof, far) =
                proven_then(scope, &fixture, tmp.path(), Box::new(|_| {}), window);
            *stray.lock().unwrap() = Some(far.try_clone().unwrap());
            let now_ms = crate::service::launch::issuer_ready::kernel::monotonic_ms().unwrap();
            let cutoff = Instant::now()
                + Duration::from_millis(proof.bound().cutoff_ms.saturating_sub(now_ms));
            armed.store(true, Ordering::SeqCst);
            let refused = format!(
                "{:#}",
                open.route
                    .join(
                        open.session,
                        proof,
                        &|| Ok(LIVE),
                        &AtomicBool::new(false),
                        |s| Witnessed::of(s, ())
                    )
                    .err()
                    .unwrap()
            );
            let until = bounded.lock().unwrap().expect("the join revalidated");
            assert!(
                until <= cutoff + Duration::from_millis(5),
                "the manager wait is bounded by the proof's cutoff"
            );
            let expected = if expire {
                "issuer-ready cutoff"
            } else {
                "record after 11"
            };
            assert!(refused.contains(expected), "{expire}: {refused}");
            assert!(!refused.contains(PUBLICATION_CLOSED), "{expire}: {refused}");
            assert!(fixture.retired.load(Ordering::SeqCst));
            drop(open.route);
            assert_eq!(open.lanes.join().unwrap().after, 0);
            drop(far);
        });
    }
}

/// Runs the join of `open` with `proof` and `witness`; returns the refusal after the lanes
/// saw nothing further.
fn join_with(
    open: Open<'_>,
    proof: IssuerReadyProof,
    deployment: &dyn Fn() -> Result<DeploymentNow>,
    witness: impl FnOnce(&ActorSession) -> Result<Witnessed<()>>,
) -> String {
    let Open {
        route,
        session,
        lanes,
    } = open;
    let refused = route
        .join(session, proof, deployment, &AtomicBool::new(false), witness)
        .err()
        .expect("the join must refuse");
    drop(route);
    assert_eq!(lanes.join().unwrap().after, 0, "nothing after the refusal");
    format!("{refused:#}")
}

#[test]
fn a_failed_or_crossed_b2_witness_refuses_the_join_and_retires() {
    type Cross = fn(&mut crate::service::launch::issuer_ready::Session);
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let (open, proof, _far) = proven(scope, &fixture, tmp.path());
        let refused = join_with(open, proof, &|| Ok(LIVE), |_| {
            Err(anyhow!("B2 service witness refused: Binding"))
        });
        assert!(refused.contains("B2 service witness refused"), "{refused}");
        assert!(
            fixture.retired.load(Ordering::SeqCst),
            "a failed P3 retires"
        );
    });

    let crossings: [Cross; 3] = [
        |s| s.generation += 1,
        |s| s.enrollment[0] ^= 1,
        |s| s.enrolled_epoch ^= 2,
    ];
    for cross in crossings {
        let tmp = crate::service::application::tests::private_temp();
        let fixture = Fixture::default();
        thread::scope(|scope| {
            let (open, proof, _far) = proven(scope, &fixture, tmp.path());
            let refused = join_with(open, proof, &|| Ok(LIVE), |s| {
                let mut other = s.readiness()?;
                cross(&mut other);
                Ok(Witnessed::bound_to(other, ()))
            });
            assert!(
                refused.contains("B2 witness for another provisional session"),
                "{refused}"
            );
            assert!(fixture.retired.load(Ordering::SeqCst));
        });
    }
}

#[test]
fn a_proof_from_another_provisional_session_never_joins() {
    if getuid().is_root() {
        return;
    }
    let (one, two) = (
        crate::service::application::tests::private_temp(),
        crate::service::application::tests::private_temp(),
    );
    let (first, second) = (Fixture::default(), Fixture::default());
    thread::scope(|scope| {
        let (open, _own, _far) = proven(scope, &first, one.path());
        let (other, foreign, _other_far) = proven(scope, &second, two.path());
        let witnessed = AtomicBool::new(false);
        let refused = join_with(open, foreign, &|| Ok(LIVE), |s| {
            witnessed.store(true, Ordering::SeqCst);
            Witnessed::of(s, ())
        });
        assert!(
            refused.contains("issuer-ready proof for another provisional session"),
            "{refused}"
        );
        assert!(
            !witnessed.load(Ordering::SeqCst),
            "a crossed proof refuses before the B2 witness runs"
        );
        assert!(first.retired.load(Ordering::SeqCst));
        assert_eq!(other.close().after, 0);
    });
}

#[test]
fn a_p1_change_or_cancellation_at_the_join_refuses_after_p3() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let (open, proof, _far) = proven(scope, &fixture, tmp.path());
        let changed = Arc::new(AtomicBool::new(false));
        let flip = Arc::clone(&changed);
        let deployment = move || -> Result<DeploymentNow> {
            Ok(if changed.load(Ordering::SeqCst) {
                ([0; 16], 1, [11; 32])
            } else {
                LIVE
            })
        };
        // The P1 writer epoch moves (to zero) while P3 runs: the final recheck refuses.
        let refused = join_with(open, proof, &deployment, |s| {
            flip.store(true, Ordering::SeqCst);
            Witnessed::of(s, ())
        });
        assert!(refused.contains("writer epoch"), "{refused}");
        assert!(fixture.retired.load(Ordering::SeqCst));
    });

    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let (open, proof, _far) = proven(scope, &fixture, tmp.path());
        let Open {
            route,
            session,
            lanes,
        } = open;
        let stop = AtomicBool::new(false);
        let refused = route
            .join(session, proof, &|| Ok(LIVE), &stop, |s| {
                stop.store(true, Ordering::SeqCst);
                Witnessed::of(s, ())
            })
            .err()
            .unwrap();
        assert!(format!("{refused:#}").contains("cancelled"), "{refused:#}");
        assert!(fixture.retired.load(Ordering::SeqCst));
        drop(route);
        assert_eq!(lanes.join().unwrap().after, 0);
    });
}

#[test]
fn a_substituted_record_refuses_the_join() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let fixture = Fixture::default();
    thread::scope(|scope| {
        let (open, proof, _far) = proven(scope, &fixture, tmp.path());
        let path = record(tmp.path());
        let refused = join_with(open, proof, &|| Ok(LIVE), |s| {
            // Same bytes, another inode: the pinned named inode no longer matches.
            let bytes = std::fs::read(&path)?;
            let staged = path.with_extension("swap");
            std::fs::write(&staged, &bytes)?;
            std::fs::rename(&staged, &path)?;
            Witnessed::of(s, ())
        });
        assert!(refused.contains("enrollment"), "{refused}");
        assert!(fixture.retired.load(Ordering::SeqCst));
    });
}

/// A real actor route with three lanes, a retained registration and an owned pair.
/// Call the returned function after closing the session to reap the fixture actor.
pub(in crate::service::linux_test_installed) fn join_for_publication<T>(
    base: &Path,
    retired: Arc<AtomicBool>,
    retire_fails: bool,
    witness: impl FnOnce(&ActorSession) -> Result<Witnessed<T>>,
) -> Result<(ActorRoute, Joined<'static, T>, impl FnOnce())> {
    let fixture = Fixture {
        retired,
        retire_fails,
        ..Fixture::default()
    };
    let far = registration_pair(&fixture);
    let mut open = open_pair(
        OwnedResponder,
        base,
        FixturePair(std::borrow::Cow::Owned(fixture)),
        Box::new(|_| {}),
    );
    let actor = thread::spawn(move || {
        let ten = receive_ten(&far);
        net::send(&far, &ready_for(&ten), &[]).unwrap();
        far
    });
    let stop = AtomicBool::new(false);
    let proof = open.issuer_ready(&|| Ok(LIVE), &stop)?;
    let far = actor.join().unwrap();
    let finish_actor = move || {
        drop(far);
        assert_eq!(open.lanes.join().unwrap().after, 0);
    };
    match open
        .route
        .join(open.session, proof, &|| Ok(LIVE), &stop, witness)
    {
        Ok(joined) => Ok((open.route, joined, finish_actor)),
        Err(error) => {
            // A refused join has already shut down the supervisor lanes.
            finish_actor();
            Err(error)
        }
    }
}
