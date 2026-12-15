//! The registered channel, scope source and lane authentication over real sockets with
//! fixture pair/link authorities: the A transport's scoped context, one cutoff, retirement
//! before unlock, and the always-required registration in production paths.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::peer::{
    AUTH_PAYLOAD, AUTH_REPLY, AUTH_REQUEST, OperationBinding, Purpose, VERB_CHILD, VERB_GRANT,
    auth_reply, lock_until,
};
use rustix::process::{PidfdFlags, getgid, getpid, getuid, pidfd_open};
use std::{
    io::{Read, Write},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
};

const LAUNCH: [u8; 16] = [0x4c; 16];
const INVOCATION: [u8; 16] = [0x49; 16];

fn me() -> Sender {
    Sender {
        pid: std::process::id(),
        uid: getuid().as_raw(),
        gid: getgid().as_raw(),
    }
}

fn link_facts() -> LinkFacts {
    LinkFacts {
        supervisor: me(),
        supervisor_start: 9,
        supervisor_image: (1, 2),
        launch_id: LAUNCH,
        invocation: INVOCATION,
        generation: 7,
        boot: [3; 16],
        installation: [4; 16],
        namespaces: [(5, 6); 4],
        owner: (1000, 1001),
        child_pid: me().pid + 1,
        child_start: 11,
    }
}

/// What the fixture does at its `n`-th census.
enum AtCensus {
    Cancel(OperationContext),
    Stall(Duration),
}

#[derive(Default)]
struct FakeLink {
    refuse_lane: AtomicBool,
    refuse_census: AtomicBool,
    revalidations: AtomicUsize,
    latch: Latch,
    /// The manager connection; a holder stalls every revalidation.
    manager: std::sync::Mutex<()>,
    censuses: AtomicUsize,
    at_census: std::sync::Mutex<Option<(usize, AtCensus)>>,
}

impl LinkAuthority for FakeLink {
    fn facts(&self) -> LinkFacts {
        link_facts()
    }

    fn check_lane(&self, socket: BorrowedFd<'_>) -> Result<OwnedFd> {
        ensure!(
            !self.refuse_lane.load(Ordering::SeqCst),
            "fixture lane refusal"
        );
        ensure!(wire::peer_credentials(socket)? == me(), "fixture peer");
        Ok(pidfd_open(getpid(), PidfdFlags::empty())?)
    }

    fn check_pidfd(&self, _: BorrowedFd<'_>) -> Result<()> {
        Ok(())
    }

    fn census(&self) -> Result<()> {
        let n = self.censuses.fetch_add(1, Ordering::SeqCst) + 1;
        let mut hook = self.at_census.lock().unwrap();
        if hook.as_ref().is_some_and(|(at, _)| *at == n) {
            match hook.take().map(|(_, action)| action) {
                Some(AtCensus::Cancel(context)) => context.cancel(),
                Some(AtCensus::Stall(time)) => thread::sleep(time),
                None => {}
            }
        }
        ensure!(
            !self.refuse_census.load(Ordering::SeqCst) && !self.latch.tripped(),
            "fixture census"
        );
        Ok(())
    }

    fn revalidate(&self, until: Instant) -> Result<()> {
        self.revalidations.fetch_add(1, Ordering::SeqCst);
        drop(lock_until(&self.manager, until)?);
        self.census()
    }

    fn revocation(&self) -> Arc<dyn Revocation> {
        Arc::new(self.latch.clone())
    }

    fn invalidate(&self) {
        self.latch.trip();
    }
}

/// The issuer view [`grant`] names.
const VIEW: ([u8; 16], [u8; 16]) = ([0x10; 16], [0x11; 16]);

fn operation(registration: [u8; 16], cutoff: Instant, link: &FakeLink) -> OperationContext {
    bound(registration, cutoff, link, VIEW)
}

fn bound(
    registration: [u8; 16],
    cutoff: Instant,
    link: &FakeLink,
    view: ([u8; 16], [u8; 16]),
) -> OperationContext {
    OperationContext::new(
        OperationBinding {
            registration,
            generation: 7,
            request: [1; 16],
            attempt: [2; 16],
            purpose: Purpose::Operation,
            issuer: Some(view),
        },
        cutoff,
        link.revocation(),
    )
}

fn enrollment(cutoff: Instant, link: &FakeLink) -> OperationContext {
    OperationContext::enrollment_only(LAUNCH, 7, cutoff, link.revocation())
}

fn grant() -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    for (i, chunk) in p[..112].chunks_mut(16).enumerate() {
        chunk.fill(0x10 + u8::try_from(i).unwrap());
    }
    p[48..64].copy_from_slice(&INVOCATION);
    p[64..80].copy_from_slice(&LAUNCH);
    p[112..120].copy_from_slice(&5_u64.to_le_bytes());
    p[120..].fill(0x77);
    p
}

/// The actor's two sockets (request, authority) and the service's authority end.
struct Sockets {
    request: (UnixStream, UnixStream),
    authority: UnixStream,
    service: UnixStream,
}

fn sockets() -> Sockets {
    let request = UnixStream::pair().unwrap();
    let (authority, service) = UnixStream::pair().unwrap();
    // The actor arms its authority socket before any traffic (before `connect` live).
    wire::arm_credentials(&authority).unwrap();
    Sockets {
        request,
        authority,
        service,
    }
}

/// One full exchange the way the frozen `exchange` runs it, answering with `payload`.
fn exchange(
    link: &ChannelLink,
    s: &Sockets,
    payload: [u8; AUTH_PAYLOAD],
) -> Result<(), Option<PayloadFault>> {
    let pending = link.begin(VERB_GRANT, [0; 16]).map_err(|_| None)?;
    let armed = pending.arm(&s.authority, &s.request.0).map_err(|_| None)?;
    let mut service = s.service.try_clone().unwrap();
    let answer = thread::spawn(move || {
        let mut request = [0; AUTH_REQUEST];
        service.read_exact(&mut request).unwrap();
        let challenge: [u8; 16] = request[1..17].try_into().unwrap();
        service
            .write_all(&auth_reply(VERB_GRANT, challenge, &payload))
            .unwrap();
    });
    let mut wire = armed.wire();
    let mut request = [0; AUTH_REQUEST];
    request[0] = VERB_GRANT;
    request[1..17].fill(0x3c);
    wire.write_all(&request).map_err(|_| None)?;
    let mut reply = [0; AUTH_REPLY];
    wire.read_exact(&mut reply).map_err(|_| None)?;
    answer.join().unwrap();
    armed
        .complete(&s.request.0, &grant_from(&reply))
        .map_err(Some)
}

fn grant_from(reply: &[u8; AUTH_REPLY]) -> [u8; AUTH_PAYLOAD] {
    reply[25..].try_into().unwrap()
}

fn retired(s: &Sockets) -> bool {
    let mut byte = [0; 1];
    s.service
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (&s.service).read(&mut byte).is_ok_and(|n| n == 0)
}

#[test]
fn a_registered_channel_needs_the_entered_original_binding() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = ChannelLink::bind(&s.authority, &s.request.0).unwrap();
    assert!(
        rustix::net::sockopt::socket_passcred(&s.authority).unwrap(),
        "SO_PASSCRED before any application byte"
    );

    // No entered context: refused, and the channel retires permanently.
    assert!(link.begin(VERB_GRANT, [0; 16]).is_err());
    assert!(retired(&s));
    let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &fake);
    let _scope = context.enter().unwrap();
    assert!(link.begin(VERB_GRANT, [0; 16]).is_err(), "latched");
}

/// A registered channel whose issuer view was pinned by issuer-open's enrollment-only
/// grant read, as `serve_on` opens it.
fn opened(fake: &FakeLink, s: &Sockets) -> ChannelLink {
    let link = ChannelLink::bind(&s.authority, &s.request.0).unwrap();
    let context = enrollment(Instant::now() + Duration::from_secs(5), fake);
    let _scope = context.enter().unwrap();
    exchange(&link, s, grant()).unwrap();
    link
}

#[test]
fn a_registered_exchange_reads_one_grant_inside_its_cutoff() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = opened(&fake, &s);
    let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &fake);
    let _scope = context.enter().unwrap();
    let before = fake.revalidations.load(Ordering::SeqCst);
    exchange(&link, &s, grant()).unwrap();
    assert!(
        fake.revalidations.load(Ordering::SeqCst) > before,
        "the manager is re-queried before the mutex"
    );
    exchange(&link, &s, grant()).unwrap();

    // A grant naming the manager invocation as the actor is a binding fault and retires.
    let mut swapped = grant();
    swapped[64..80].copy_from_slice(&INVOCATION);
    swapped[48..64].copy_from_slice(&LAUNCH);
    assert_eq!(
        exchange(&link, &s, swapped),
        Err(Some(PayloadFault::Binding))
    );
    assert!(retired(&s));
}

#[test]
fn mismatched_expired_revoked_or_out_of_binding_exchanges_refuse() {
    type Case = fn(&FakeLink) -> (OperationContext, u8, [u8; 16]);
    let cases: [Case; 5] = [
        |f| {
            (
                operation([9; 16], Instant::now() + Duration::from_secs(5), f),
                VERB_GRANT,
                [0; 16],
            )
        },
        |f| (operation(LAUNCH, Instant::now(), f), VERB_GRANT, [0; 16]),
        |f| {
            f.latch.trip();
            (
                operation(LAUNCH, Instant::now() + Duration::from_secs(5), f),
                VERB_GRANT,
                [0; 16],
            )
        },
        |f| {
            (
                operation(LAUNCH, Instant::now() + Duration::from_secs(5), f),
                VERB_CHILD,
                [3; 16],
            )
        },
        |f| {
            f.refuse_census.store(true, Ordering::SeqCst);
            (
                operation(LAUNCH, Instant::now() + Duration::from_secs(5), f),
                VERB_GRANT,
                [0; 16],
            )
        },
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let fake = Arc::new(FakeLink::default());
        let _registered = install_test_link(fake.clone());
        let s = sockets();
        let link = opened(&fake, &s);
        let (context, verb, arg) = case(&fake);
        let _scope = context.enter().unwrap();
        assert!(link.begin(verb, arg).is_err(), "case {i}");
        assert!(retired(&s), "case {i} retires the channel");
    }
}

#[test]
fn an_abandoned_armed_exchange_retires_before_unlock() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = opened(&fake, &s);
    let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &fake);
    let _scope = context.enter().unwrap();
    let lock = std::sync::Mutex::new(());
    {
        let _guard = lock.lock().unwrap();
        let pending = link.begin(VERB_GRANT, [0; 16]).unwrap();
        let armed = pending.arm(&s.authority, &s.request.0).unwrap();
        drop(armed);
        // Still under the lock: the channel is already shut down.
        assert!(retired(&s));
    }
    assert!(link.begin(VERB_GRANT, [0; 16]).is_err());
}

#[test]
fn a_bounded_lock_wait_refuses_at_the_cutoff() {
    let s = sockets();
    let link = ChannelLink::bind(&s.authority, &s.request.0).unwrap();
    let fake = FakeLink::default();
    let context = operation(LAUNCH, Instant::now() + Duration::from_millis(30), &fake);
    let _scope = context.enter().unwrap();
    let pending = link.begin(VERB_GRANT, [0; 16]).unwrap();
    let started = Instant::now();
    while pending.wait().is_ok() {
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the wait is bounded"
        );
    }
    drop(pending);
    assert!(retired(&s), "an expired wait retires the channel");
}

#[test]
fn binding_refuses_a_lane_the_link_does_not_authenticate() {
    let fake = Arc::new(FakeLink::default());
    fake.refuse_lane.store(true, Ordering::SeqCst);
    let _registered = install_test_link(fake);
    let s = sockets();
    assert!(ChannelLink::bind(&s.authority, &s.request.0).is_err());
}

#[test]
fn the_scope_source_exists_only_for_a_registered_link() {
    assert!(ScopeSource::registered().is_err());
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let source = ScopeSource::registered().unwrap();
    let f = link_facts();
    let pids = (f.supervisor.pid, f.child_pid);
    let starts = (f.supervisor_start, f.child_start);
    let ids = (f.supervisor.uid, f.supervisor.gid);
    // The record must name exactly the registered pair, and only coherent facts (a root
    // supervisor) are accepted at all.
    assert_eq!(
        source
            .check_record(pids, starts, ids, (INVOCATION, LAUNCH), f.boot)
            .is_ok(),
        f.coherent()
    );
    assert!(
        source
            .check_record(pids, starts, ids, (LAUNCH, INVOCATION), f.boot)
            .is_err(),
        "swapped invocations"
    );
    assert!(
        source
            .check_record((pids.1, pids.0), starts, ids, (INVOCATION, LAUNCH), f.boot)
            .is_err(),
        "swapped roles"
    );
    let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
    let sample = source
        .service(pidfd.as_fd(), (pids.0, ids, starts.0), (INVOCATION, LAUNCH))
        .unwrap();
    assert_eq!((sample.0, sample.1, sample.4), (pids.0, starts.0, (1, 2)));
    assert!(
        source
            .service(pidfd.as_fd(), (pids.0, ids, starts.0), (LAUNCH, INVOCATION))
            .is_err(),
        "swapped invocations"
    );
    assert!(
        source
            .service(
                pidfd.as_fd(),
                (pids.0 + 9, ids, starts.0),
                (INVOCATION, LAUNCH)
            )
            .is_err(),
        "another PID"
    );
}

#[test]
fn the_scope_hook_requires_the_same_live_context_at_return() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let source = ScopeSource::registered().unwrap();
    assert!(
        ScopeHook::capture().at_return(Some(&source), VIEW).is_err(),
        "missing"
    );
    assert!(
        ScopeHook::capture().at_return(None, VIEW).is_ok(),
        "test fallback"
    );
    let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &fake);
    let scope = context.enter().unwrap();
    let hook = ScopeHook::capture();
    hook.at_return(Some(&source), VIEW).unwrap();
    assert!(
        hook.at_return(Some(&source), ([0x10; 16], [0x12; 16]))
            .is_err(),
        "another issuer view"
    );
    drop(scope);
    assert!(
        hook.at_return(Some(&source), VIEW).is_err(),
        "left the scope"
    );
    let other = operation([9; 16], Instant::now() + Duration::from_secs(5), &fake);
    let _scope = other.enter().unwrap();
    assert!(
        ScopeHook::capture().at_return(Some(&source), VIEW).is_err(),
        "mismatched"
    );
    fake.invalidate();
    assert!(
        ScopeHook::capture().at_return(None, VIEW).is_err(),
        "revoked"
    );
}

#[test]
fn the_scope_hook_rechecks_the_context_after_its_final_census() {
    for stall in [false, true] {
        let fake = Arc::new(FakeLink::default());
        let _registered = install_test_link(fake.clone());
        let source = ScopeSource::registered().unwrap();
        let cutoff = Instant::now() + Duration::from_millis(if stall { 50 } else { 5_000 });
        let context = operation(LAUNCH, cutoff, &fake);
        let _scope = context.enter().unwrap();
        let hook = ScopeHook::capture();
        let next = fake.censuses.load(Ordering::SeqCst) + 1;
        let action = if stall {
            AtCensus::Stall(Duration::from_millis(100))
        } else {
            AtCensus::Cancel(context.clone())
        };
        *fake.at_census.lock().unwrap() = Some((next, action));
        assert!(
            hook.at_return(Some(&source), VIEW).is_err(),
            "expiry or cancellation during the final census (stall {stall})"
        );
    }
}

struct FakePair {
    facts: PairFacts,
    refuse: bool,
    checked: usize,
}

impl PairAuthority for FakePair {
    fn facts(&self) -> PairFacts {
        self.facts
    }

    fn check_lane(&mut self, socket: BorrowedFd<'_>, _: Instant) -> Result<OwnedFd> {
        self.checked += 1;
        ensure!(!self.refuse, "fixture refusal");
        ensure!(
            wire::peer_credentials(socket)? == self.facts.child,
            "fixture peer"
        );
        Ok(pidfd_open(getpid(), PidfdFlags::empty())?)
    }

    fn check_pidfd(&mut self, _: BorrowedFd<'_>) -> Result<()> {
        Ok(())
    }

    fn revalidate(&mut self, _: Instant) -> Result<()> {
        Ok(())
    }

    fn retire(&mut self) -> Result<()> {
        Ok(())
    }
}

fn pair_facts() -> PairFacts {
    PairFacts {
        owner: (me().uid, me().gid),
        child: me(),
        child_start: 11,
        child_image: (1, 3),
        launch_id: LAUNCH,
        invocation: INVOCATION,
        boot: [3; 16],
        installation: [4; 16],
        supervisor_pid: me().pid + 1,
        supervisor_start: 9,
        supervisor_image: (1, 2),
        namespaces: [(5, 6); 4],
    }
}

#[test]
fn a_lane_is_authenticated_before_any_byte() {
    let (service, actor) = UnixStream::pair().unwrap();
    wire::arm_credentials(&service).unwrap();
    let mut refusing = FakePair {
        facts: pair_facts(),
        refuse: true,
        checked: 0,
    };
    let until = Instant::now() + Duration::from_secs(5);
    assert!(accept_lane(&mut refusing, service, until).is_err());
    assert_eq!(refusing.checked, 1);
    actor
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0; 1];
    assert_eq!(
        (&actor).read(&mut byte).unwrap(),
        0,
        "no byte before refusal"
    );

    let (service, mut actor) = UnixStream::pair().unwrap();
    let mut pair = FakePair {
        facts: pair_facts(),
        refuse: false,
        checked: 0,
    };
    let (unarmed, _peer) = UnixStream::pair().unwrap();
    assert!(
        accept_lane(&mut pair, unarmed, until).is_err(),
        "a lane armed only after traffic could queue refuses"
    );
    // Accepted sockets inherit the listener's pre-`listen` arming.
    wire::arm_credentials(&service).unwrap();
    let mut lane = accept_lane(&mut pair, service, until).unwrap();
    assert!(
        lane.peer_pidfd().is_some(),
        "the original peer pidfd is retained"
    );
    assert!(rustix::net::sockopt::socket_passcred(lane.get_ref()).unwrap());
    actor.write_all(b"ok").unwrap();
    let mut got = [0; 2];
    lane.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ok");
    assert!(
        accept_lane(&mut pair, UnixStream::pair().unwrap().0, Instant::now()).is_err(),
        "past the deadline"
    );
}

#[test]
fn an_actor_lane_connects_only_to_the_registered_supervisor() {
    let fake = FakeLink::default();
    let (actor, _service) = UnixStream::pair().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    assert!(
        connect_lane(&fake, actor, until).is_err(),
        "not armed before connect"
    );
    let (actor, _service) = UnixStream::pair().unwrap();
    wire::arm_credentials(&actor).unwrap();
    let lane = connect_lane(&fake, actor, until).unwrap();
    assert!(rustix::net::sockopt::socket_passcred(lane.get_ref()).unwrap());
    assert!(
        lane.peer_pidfd().is_some(),
        "the original peer pidfd is retained"
    );
    let before = fake.revalidations.load(Ordering::SeqCst);
    let (authority, _service) = UnixStream::pair().unwrap();
    wire::arm_credentials(&authority).unwrap();
    let (_authority, _peer) = connect_authority(&fake, authority, until).unwrap();
    assert!(
        fake.revalidations.load(Ordering::SeqCst) > before,
        "the authority socket gets the manager at connect"
    );
    fake.refuse_lane.store(true, Ordering::SeqCst);
    let (actor, _service) = UnixStream::pair().unwrap();
    wire::arm_credentials(&actor).unwrap();
    assert!(connect_lane(&fake, actor, until).is_err());
}

#[test]
fn an_immediate_preamble_carries_credentials_on_a_lane_armed_before_connect() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("actor.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            // The service writes its preamble the instant it accepts.
            let (mut lane, _) = listener.accept().unwrap();
            // The unarmed second client may already be gone.
            let _ = lane.write_all(&[0x5a; 48]);
            thread::sleep(Duration::from_millis(50));
        }
    });
    let fake = FakeLink::default();
    let until = Instant::now() + Duration::from_secs(5);
    let mut lane = connect_lane(&fake, wire::connect_armed(&path).unwrap(), until).unwrap();
    let mut preamble = [0; 48];
    lane.read_exact(&mut preamble).unwrap();
    assert_eq!(
        preamble, [0x5a; 48],
        "every span carried the peer's credentials"
    );
    // A socket connected unarmed is refused before any byte is read.
    let late = UnixStream::connect(&path).unwrap();
    assert!(connect_lane(&fake, late, until).is_err());
    server.join().unwrap();
}

#[test]
fn nested_exchanges_share_one_shortened_operation_cutoff() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = opened(&fake, &s);
    let far = Instant::now() + Duration::from_secs(30);
    let context = operation(LAUNCH, far, &fake);
    let _scope = context.enter().unwrap();
    let entry = Instant::now();
    exchange(&link, &s, grant()).unwrap();
    let first = context.cutoff();
    assert!(
        first <= entry + EXCHANGE_LIMIT + Duration::from_millis(50) && first < far,
        "the shared context cutoff, not a local copy, is shortened"
    );
    exchange(&link, &s, grant()).unwrap();
    assert!(
        context.cutoff() <= first,
        "a nested exchange never extends it"
    );
}

#[test]
fn a_stalled_manager_refuses_inside_the_exchange_cutoff() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = opened(&fake, &s);
    let context = operation(LAUNCH, Instant::now() + Duration::from_millis(100), &fake);
    let _scope = context.enter().unwrap();
    let started = Instant::now();
    let held = fake.manager.lock().unwrap();
    assert!(link.begin(VERB_GRANT, [0; 16]).is_err());
    drop(held);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "contention counts against the same absolute cutoff"
    );
    assert!(retired(&s));
}

#[test]
fn cancellation_or_expiry_during_the_final_census_refuses() {
    // Count the censuses of one clean exchange: the last one is the final census.
    let probe = Arc::new(FakeLink::default());
    let finals = {
        let _registered = install_test_link(probe.clone());
        let s = sockets();
        let link = opened(&probe, &s);
        let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &probe);
        let _scope = context.enter().unwrap();
        let before = probe.censuses.load(Ordering::SeqCst);
        exchange(&link, &s, grant()).unwrap();
        probe.censuses.load(Ordering::SeqCst) - before
    };
    for stall in [false, true] {
        let fake = Arc::new(FakeLink::default());
        let _registered = install_test_link(fake.clone());
        let s = sockets();
        let link = opened(&fake, &s);
        let cutoff = Instant::now() + Duration::from_millis(if stall { 300 } else { 5_000 });
        let context = operation(LAUNCH, cutoff, &fake);
        let _scope = context.enter().unwrap();
        let at = fake.censuses.load(Ordering::SeqCst) + finals;
        let action = if stall {
            AtCensus::Stall(Duration::from_millis(400))
        } else {
            AtCensus::Cancel(context.clone())
        };
        *fake.at_census.lock().unwrap() = Some((at, action));
        assert_eq!(
            exchange(&link, &s, grant()),
            Err(Some(PayloadFault::Binding)),
            "stall {stall}"
        );
        assert!(retired(&s));
    }
}

#[test]
fn a_guest_operation_needs_the_original_issuer_view() {
    let fake = Arc::new(FakeLink::default());
    let _registered = install_test_link(fake.clone());
    let s = sockets();
    let link = ChannelLink::bind(&s.authority, &s.request.0).unwrap();
    {
        let context = operation(LAUNCH, Instant::now() + Duration::from_secs(5), &fake);
        let _scope = context.enter().unwrap();
        assert!(
            link.begin(VERB_GRANT, [0; 16]).is_err(),
            "no guest use before issuer-open pinned the view"
        );
    }
    let s = sockets();
    let link = opened(&fake, &s);
    let other = bound(
        LAUNCH,
        Instant::now() + Duration::from_secs(5),
        &fake,
        ([0x10; 16], [0x12; 16]),
    );
    let _scope = other.enter().unwrap();
    assert!(
        link.begin(VERB_GRANT, [0; 16]).is_err(),
        "another issuer view"
    );
}

#[test]
fn registration_facts_are_coherent_or_refused() {
    let mut root_link = link_facts();
    root_link.supervisor = Sender {
        pid: 400,
        uid: 0,
        gid: 0,
    };
    root_link.child_pid = 401;
    assert!(root_link.coherent());
    for mutate in [
        (|f: &mut LinkFacts| f.launch_id = f.invocation) as fn(&mut LinkFacts),
        |f| f.supervisor.uid = 1000,
        |f| f.child_pid = f.supervisor.pid,
        |f| f.generation = 0,
        |f| f.boot = [0; 16],
        |f| f.owner.0 = 0,
        |f| f.child_start = 0,
    ] {
        let mut bad = root_link;
        mutate(&mut bad);
        assert!(!bad.coherent(), "{bad:?}");
    }
    let mut pair = pair_facts();
    pair.owner = (1000, 1001);
    pair.child = Sender {
        pid: 401,
        uid: 1000,
        gid: 1001,
    };
    pair.supervisor_pid = 400;
    assert!(pair.coherent());
    for mutate in [
        (|f: &mut PairFacts| f.launch_id = f.invocation) as fn(&mut PairFacts),
        |f| f.child.uid = 0,
        |f| f.owner = (0, 0),
        |f| f.supervisor_pid = f.child.pid,
        |f| f.installation = [0; 16],
        |f| f.child_start = 0,
    ] {
        let mut bad = pair;
        mutate(&mut bad);
        assert!(!bad.coherent(), "{bad:?}");
    }
}

#[test]
fn a_manager_cutoff_never_outlives_the_deadline() {
    assert!(manager_cutoff(Instant::now()).is_err());
    let before = Instant::now();
    let far = before + Duration::from_secs(30);
    let cutoff = manager_cutoff(far).unwrap();
    assert!(cutoff > before && cutoff <= Instant::now() + MANAGER_BUDGET);
    let near = Instant::now() + Duration::from_millis(200);
    assert_eq!(manager_cutoff(near).unwrap(), near, "the deadline itself");
}

/// Fix 3/3 R1 #4: the manager cutoff is fixed as an absolute instant before the side
/// census, so a delayed census that spends the remaining budget refuses before the
/// query starts (no bus call), and a prompt one hands the query that same instant.
#[test]
fn a_side_census_that_spends_the_manager_budget_starts_no_query() {
    let until = Instant::now() + Duration::from_millis(50);
    let queries = std::cell::Cell::new(0);
    let refused = manager_confirm(
        until,
        || {
            // The delayed side census: it returns only after the whole budget is spent.
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        },
        |(), _| {
            queries.set(queries.get() + 1);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(refused.to_string(), "manager cutoff spent before the query");
    assert_eq!(queries.get(), 0, "no query, so no bus call, after expiry");

    let entry = Instant::now();
    let until = entry + Duration::from_secs(30);
    let handed = manager_confirm(until, || Ok(7), |handle, cutoff| Ok((handle, cutoff))).unwrap();
    assert_eq!(handed.0, 7);
    assert!(
        handed.1 <= until && handed.1 <= Instant::now() + MANAGER_BUDGET,
        "the query receives the absolute cutoff, fixed before the census"
    );
    assert!(handed.1 > entry);
    assert!(manager_confirm(Instant::now(), || Ok(()), |(), _| Ok(())).is_err());
}
