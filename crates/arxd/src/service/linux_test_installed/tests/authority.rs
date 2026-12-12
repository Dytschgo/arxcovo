//! Service–actor authority: kernel-observed peers, forged invocations and strict parsing.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    clock::KernelClock, grants::RevokeAck, protocol::Scope,
};
use rustix::process::{getgid, getpid, getuid};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Instant,
};

const UNIT: &str = "/user.slice/arx-linux-test-actor.service";
const REAL: [u8; 16] = [0x5a; 16];
const FORGED: [u8; 16] = [0xa5; 16];

struct FixtureProbe {
    uid: u32,
    cgroup: &'static str,
    /// The pid every connection after the first reports (a different process when set).
    later_pid: Option<u32>,
    seen: AtomicUsize,
}

fn probe(uid: u32, cgroup: &'static str) -> FixtureProbe {
    FixtureProbe {
        uid,
        cgroup,
        later_pid: None,
        seen: AtomicUsize::new(0),
    }
}

impl PeerProbe for FixtureProbe {
    fn observe(&self, _: &UnixStream) -> Result<Observed> {
        let first = self.seen.fetch_add(1, Ordering::SeqCst) == 0;
        let pid = if first {
            4_242
        } else {
            self.later_pid.unwrap_or(4_242)
        };
        Ok(Observed {
            facts: PeerFacts {
                pid,
                uid: self.uid,
                gid: getgid().as_raw(),
                start_ticks: 77,
                cgroup: self.cgroup.to_owned(),
            },
            pidfd: pidfd_open(getpid(), PidfdFlags::empty())?,
            invocation: REAL,
            image: (1, [2; 16]),
        })
    }
}

fn config(owner: (u32, u32)) -> RouteConfig {
    RouteConfig {
        owner,
        unit_cgroup: UNIT.to_owned(),
        installation: [1; 16],
        boot: [2; 16],
        principal: "owner".to_owned(),
        service: RecordInvocation {
            id: [3; 16],
            pid: std::process::id(),
            start_ticks: 9,
            image: (4, [5; 16]),
        },
        namespaces: [[6; 16], [7; 16], [8; 16], [9; 16]],
        writer_epoch: [10; 16],
        policy_generation: 1,
        workload_policy: [11; 32],
        service_ids: (0, 0),
    }
}

fn clock() -> Arc<PairedClock> {
    Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap())
}

fn route(base: &Path, probe: FixtureProbe) -> ActorRoute {
    let owner = (getuid().as_raw(), getgid().as_raw());
    ActorRoute::bind_in(
        ListenerCustody::fixture(base, owner).unwrap(),
        config(owner),
        Arc::new(probe),
        clock(),
    )
    .unwrap()
}

/// One actor-side connection: reads the preamble and answers `hello`, or its own `Hello`.
fn hello(socket: &Path, replay: Option<&Frame>) -> Option<(UnixStream, Session, Frame)> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut pre = [0; PREAMBLE];
    stream.read_exact(&mut pre).ok()?;
    let mut session = Session::new(Role::Actor, binding_from_preamble(&pre, REAL)).unwrap();
    let deadline = clock().sample().unwrap().release().monotonic_ms + 5_000;
    let frame = session
        .next(Verb::Hello, Scope::default(), deadline, Vec::new())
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

/// Runs one accept against a client that answers the preamble with `invocation`'s `Hello`.
fn attempt(
    probe: FixtureProbe,
    invocation: [u8; 16],
) -> (Result<ActorSession>, tempfile::TempDir, usize) {
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path(), probe);
    let socket = tmp.path().join("installed/service/actor.sock");
    let (tx, rx) = mpsc::channel();
    let client = thread::spawn(move || {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut pre = [0; PREAMBLE];
        if stream.read_exact(&mut pre).is_err() {
            return tx.send(0).unwrap();
        }
        let mut session =
            Session::new(Role::Actor, binding_from_preamble(&pre, invocation)).unwrap();
        let deadline = clock().sample().unwrap().release().monotonic_ms + 5_000;
        let hello = session
            .next(Verb::Hello, Scope::default(), deadline, Vec::new())
            .unwrap();
        write_frame(&mut stream, &hello).unwrap();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        tx.send(PREAMBLE + rest.len()).unwrap();
    });
    let accepted = route.accept(&AtomicBool::new(false));
    drop(route);
    client.join().unwrap();
    (accepted, tmp, rx.recv().unwrap())
}

#[test]
fn forged_actor_or_cli_invocation_mints_nothing() {
    if getuid().is_root() {
        return; // verify_actor_peer refuses a root owner by design
    }
    let me = getuid().as_raw();
    // A CLI process (or another invocation) sending `Hello`: the binding differs from the
    // kernel-observed invocation, so accept refuses before any record, epoch or reply.
    let (forged, tmp, read) = attempt(probe(me, UNIT), FORGED);
    assert!(forged.is_err());
    let record = tmp.path().join("installed/owner-enrollment.v1");
    assert!(!record.exists(), "no enrollment record");
    assert_eq!(read, PREAMBLE, "only the preamble was sent; no Enrolled");
    // A peer outside the actor unit or with another uid gets no byte at all.
    for probe in [probe(me, "/user.slice/other.service"), probe(me + 1, UNIT)] {
        let (refused, tmp, read) = attempt(probe, REAL);
        assert!(refused.is_err());
        assert!(!tmp.path().join("installed/owner-enrollment.v1").exists());
        assert_eq!(read, 0, "no preamble");
    }
}

/// What the enrolled actor saw: the `Enrolled` body (identical on both lanes), its `ARXAUTH1`
/// grant reply, the control lane's first pushed grant, and its replayable request `Hello`.
struct Enrolled {
    body: Vec<u8>,
    auth: Vec<u8>,
    pushed: Vec<u8>,
    hello: Frame,
}

/// A full actor: request lane, authority channel, control lane, then one control grant.
fn full_actor(socket: &Path) -> Enrolled {
    let (mut stream, mut session, greeting) = hello(socket, None).unwrap();
    let body = enrolled(&mut stream, &mut session).expect("Enrolled");
    let mut authority = UnixStream::connect(socket).unwrap();
    authority
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = [0; 33];
    request[0] = 1;
    request[1..17].fill(0x3c);
    authority.write_all(&request).unwrap();
    let mut auth = vec![0; 8 + 1 + 16 + 152];
    let (mut control, mut lane, _) = hello(socket, None).unwrap();
    let again = enrolled(&mut control, &mut lane).expect("control Enrolled");
    assert_eq!(
        again, body,
        "the control lane is enrolled into the same session"
    );
    authority.read_exact(&mut auth).unwrap();
    let grant = read_frame(&mut control).unwrap();
    lane.accept(&grant, clock().sample().unwrap().release().monotonic_ms)
        .unwrap();
    assert_eq!(grant.verb, Verb::Grant);
    let reply = lane
        .next(Verb::Status, grant.scope, grant.deadline_mono_ms, vec![1])
        .unwrap();
    write_frame(&mut control, &reply).unwrap();
    // Hold every lane until the service drops the session.
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    Enrolled {
        body,
        auth,
        pushed: grant.body,
        hello: greeting,
    }
}

fn enroll(base: &Path) -> (Enrolled, Vec<u8>) {
    let route = route(base, probe(getuid().as_raw(), UNIT));
    let socket = base.join("installed/service/actor.sock");
    let actor = thread::spawn(move || full_actor(&socket));
    let session = route.accept(&AtomicBool::new(false)).unwrap();
    assert_eq!(session.actor_pid(), 4_242);
    assert_eq!(session.invocation(), REAL);
    session.push_grant(&[0x47; 101]).unwrap();
    let record = std::fs::read(base.join("installed/owner-enrollment.v1")).unwrap();
    drop(session);
    drop(route);
    (actor.join().unwrap(), record)
}

#[test]
fn an_enrolled_actor_gets_its_record_lanes_and_authority_grant() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let (seen, record) = enroll(tmp.path());
    assert_eq!(record.len(), 364, "owner-enrollment.v1");
    let (epoch, installation, principal) = decode_enrolled(&seen.body).unwrap();
    assert!(epoch & 1 == 1 && installation == [1; 16] && principal == "owner");
    assert_eq!(&seen.auth[..9], b"ARXAUTH1\x01");
    assert_eq!(
        &seen.auth[9..25],
        &[0x3c; 16],
        "the reply echoes the request nonce"
    );
    let payload = &seen.auth[25..];
    assert_eq!(
        &payload[64..80],
        &REAL,
        "the kernel-observed actor invocation"
    );
    assert_eq!(&payload[112..120], &1u64.to_le_bytes(), "policy generation");
    assert_eq!(&payload[120..], &[11; 32], "workload policy");
    assert_eq!(
        seen.pushed,
        vec![0x47; 101],
        "the control lane carries the grant"
    );
}

#[test]
fn an_authority_channel_from_another_process_mints_no_session() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let mut other = probe(getuid().as_raw(), UNIT);
    other.later_pid = Some(4_243);
    let route = route(tmp.path(), other);
    let socket = tmp.path().join("installed/service/actor.sock");
    let actor = thread::spawn(move || {
        let (mut stream, mut session, _) = hello(&socket, None).unwrap();
        let body = enrolled(&mut stream, &mut session);
        let authority = UnixStream::connect(&socket).unwrap();
        authority
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0; 1];
        let refused = (&authority).read(&mut byte).map_or(true, |n| n == 0);
        (body.is_some(), refused)
    });
    let accepted = route.accept(&AtomicBool::new(false));
    drop(route);
    let (enrolled_first, refused) = actor.join().unwrap();
    assert!(enrolled_first && refused);
    assert!(accepted.is_err(), "no session for a second process");
}

#[test]
fn a_restarted_service_rewrites_the_record_and_refuses_the_old_actor() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let (old, first) = enroll(tmp.path());
    // Restart: a new route on the same root. The old actor's `Hello`, bound to the previous
    // preamble challenge, is refused before any record is written or any byte is sent back.
    let route = route(tmp.path(), probe(getuid().as_raw(), UNIT));
    let socket = tmp.path().join("installed/service/actor.sock");
    let replay = old.hello.clone();
    let actor = thread::spawn(move || {
        let (mut stream, mut session, _) = hello(&socket, Some(&replay)).unwrap();
        enrolled(&mut stream, &mut session)
    });
    assert!(route.accept(&AtomicBool::new(false)).is_err());
    drop(route);
    assert_eq!(
        actor.join().unwrap(),
        None,
        "the old actor gets no Enrolled"
    );
    let unchanged = std::fs::read(tmp.path().join("installed/owner-enrollment.v1")).unwrap();
    assert_eq!(unchanged, first, "a refused actor rewrites nothing");
    let (fresh, second) = enroll(tmp.path());
    assert_ne!(
        second, first,
        "the restarted service enrolls a new session record"
    );
    assert_ne!(fresh.body[..8], old.body[..8], "a new grant epoch");
}

#[test]
fn accept_is_bounded_when_no_actor_connects() {
    if getuid().is_root() {
        return; // the route refuses a root owner by design
    }
    let tmp = crate::service::application::tests::private_temp();
    let route = route(tmp.path(), probe(getuid().as_raw(), UNIT));
    let t = Instant::now();
    assert!(
        route
            .accept_verified(Duration::from_millis(200), &AtomicBool::new(false))
            .is_err()
    );
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "accept waited past its deadline"
    );
    assert!(ACCEPT_DEADLINE <= Duration::from_secs(30));
}

#[test]
fn cancelled_open_retires_its_listener_without_enrolling() {
    let tmp = crate::service::application::tests::private_temp();
    let ids = (getuid().as_raw(), getgid().as_raw());
    let mut custody = ListenerCustody::fixture(tmp.path(), ids).unwrap();
    let listener = custody.bind().unwrap();
    let mut route = ActorRoute {
        listener: Some(listener),
        custody,
        cfg: config(ids),
        probe: Arc::new(probe(ids.0, UNIT)),
        clock: clock(),
    };
    let stop = AtomicBool::new(true);
    let result = route.accept(&stop);
    assert!(result.is_err_and(|error| error.to_string() == "TEST open cancelled"));
    assert!(!tmp.path().join("installed/owner-enrollment.v1").exists());
    route.retire().unwrap();
    assert!(!tmp.path().join("installed/service/actor.sock").exists());
}

#[test]
fn procfs_facts_parse_strictly() {
    let stat = "42 (a) b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20";
    assert_eq!(start_ticks(stat).unwrap(), 987_654);
    assert!(start_ticks("42 (x) S 1 2").is_err());
    let env = b"A=1\0INVOCATION_ID=0123456789abcdef0123456789abcdef\0B=2\0";
    assert_eq!(environ_invocation(env).unwrap()[0], 0x01);
    assert!(environ_invocation(b"A=1\0").is_err(), "missing");
    let twice = [&env[..], &env[..]].concat();
    assert!(environ_invocation(&twice).is_err(), "duplicate");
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
