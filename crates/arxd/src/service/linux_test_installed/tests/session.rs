//! The service session's two lanes: a lease renewal and a `Revoke` complete promptly on the
//! control lane while a guest Start holds the request lane, and a transport failure on either
//! lane ends the session.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    clock::KernelClock,
    grants::{EffectGrant, GrantKind, GrantRequest},
    protocol::{Binding, Role},
};
use rustix::process::{PidfdFlags, getpid, pidfd_open};
use std::{
    os::unix::net::UnixStream,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const EPOCH: u64 = 7;
/// Generous bound for a control-lane round trip on a loaded CI runner; the in-flight Start is
/// held for far longer than this.
const PROMPT: Duration = Duration::from_secs(2);
const HELD: Duration = Duration::from_secs(10);

#[test]
fn a_pause_after_sampling_cannot_extend_the_journal_deadline() {
    let clock = PairedClock::open(Box::new(KernelClock)).unwrap();
    let sample = clock.sample().unwrap();
    let now = sample.release().monotonic_ms;
    let anchor = sample.vm().monotonic;
    assert_eq!(
        journal_cutoff(sample, now + 5_001).unwrap(),
        anchor + Duration::from_secs(5)
    );
    thread::sleep(Duration::from_millis(20));
    assert!(journal_cutoff(sample, now + 10).is_err());
}

fn binding(challenge: u8) -> Binding {
    Binding {
        challenge: [challenge; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    }
}

struct Actor {
    stream: UnixStream,
    session: Session,
}

impl Actor {
    fn read(&mut self, clock: &PairedClock) -> Frame {
        let frame = read_frame(&mut self.stream).unwrap();
        let now = clock.sample().unwrap().release().monotonic_ms;
        self.session.accept(&frame, now).unwrap();
        frame
    }

    fn reply(&mut self, to: &Frame, verb: Verb, body: Vec<u8>) {
        let reply = self
            .session
            .next(verb, to.scope, to.deadline_mono_ms, body)
            .unwrap();
        write_frame(&mut self.stream, &reply).unwrap();
    }
}

/// The service session plus the actor ends of its request and control lanes.
fn session(clock: &Arc<PairedClock>) -> (Arc<ActorSession<'static>>, Actor, Actor) {
    let (service_request, actor_request) = UnixStream::pair().unwrap();
    let (service_control, actor_control) = UnixStream::pair().unwrap();
    let lane = |stream, challenge| {
        Lane::new(
            crate::service::linux_test_installed::peer::wire::PeerStream::local(stream).unwrap(),
            Session::new(Role::Service, binding(challenge)).unwrap(),
        )
    };
    let actor = |stream, challenge| Actor {
        stream,
        session: Session::new(Role::Actor, binding(challenge)).unwrap(),
    };
    let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
    let session = ActorSession::assemble(
        lane(service_request, 1),
        lane(service_control, 9),
        pidfd,
        Arc::clone(clock),
        (EPOCH, [4; 16], std::process::id()),
    );
    (
        Arc::new(session),
        actor(actor_request, 1),
        actor(actor_control, 9),
    )
}

impl ActorSession<'static> {
    pub(in crate::service::linux_test_installed) fn with_test_lanes(run: impl FnOnce(Arc<Self>)) {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
        let (service, _request, _control) = session(&clock);
        run(service);
    }
}

fn grant(registry: &GrantRegistry, clock: &PairedClock) -> EffectGrant {
    let now = clock.sample().unwrap().release().monotonic_ms;
    let req = GrantRequest {
        boot: [5; 16],
        operation: [5; 16],
        kind: GrantKind::Start,
        activation_digest: [6; 32],
        by_mono_ms: now + 60_000,
        receipts_expire_mono_ms: now + 600_000,
    };
    registry.issue_fixture(req, now).unwrap()
}

#[test]
fn renewal_and_revoke_complete_while_a_start_is_in_flight() {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let (session, mut request, mut control) = session(&clock);
    let registry = GrantRegistry::new(EPOCH).unwrap();
    let issued = grant(&registry, &clock);

    let (started, held) = (mpsc::channel(), mpsc::channel::<()>());
    let request_clock = Arc::clone(&clock);
    let actor_request = thread::spawn(move || {
        let start = request.read(&request_clock);
        assert_eq!(start.verb, Verb::GuestStart);
        started.0.send(()).unwrap();
        // The Start stays in flight until the test has finished its control-lane traffic.
        held.1.recv_timeout(HELD).unwrap();
        request.reply(&start, Verb::Status, b"\"Started\"".to_vec());
    });
    let control_clock = Arc::clone(&clock);
    let id = issued.grant_id();
    let actor_control = thread::spawn(move || {
        let renewal = control.read(&control_clock);
        assert_eq!(renewal.verb, Verb::Grant);
        assert_eq!(renewal.body.len(), 101);
        assert_eq!(
            &renewal.body[4..20],
            &id[..],
            "the renewal names the held grant"
        );
        control.reply(&renewal, Verb::Status, vec![1]);
        let revoke = control.read(&control_clock);
        assert_eq!(revoke.verb, Verb::Revoke);
        assert_eq!(revoke.body, EPOCH.to_le_bytes());
        let mut ack = EPOCH.to_le_bytes().to_vec();
        ack.extend_from_slice(&1u16.to_le_bytes());
        ack.extend_from_slice(&id);
        ack.push(1);
        control.reply(&revoke, Verb::RevokeAck, ack);
    });

    let caller = Arc::clone(&session);
    let start = thread::spawn(move || {
        caller.call(Verb::GuestStart, Scope::default(), Vec::new(), HELD, None)
    });
    started.1.recv_timeout(HELD).unwrap();

    let t = Instant::now();
    session.renew(&registry, issued.grant_id()).unwrap();
    assert!(t.elapsed() < PROMPT, "renewal waited behind the Start");
    let t = Instant::now();
    assert_eq!(session.revoke(&registry), RevokeOutcome::Revoked);
    assert!(t.elapsed() < PROMPT, "revoke waited behind the Start");
    assert!(!start.is_finished(), "the Start is still in flight");
    actor_control.join().unwrap();

    held.0.send(()).unwrap();
    let (verb, body) = start.join().unwrap().unwrap();
    assert_eq!((verb, body), (Verb::Status, b"\"Started\"".to_vec()));
    actor_request.join().unwrap();
    assert!(session.alive());
}

#[test]
fn a_dropped_control_lane_fails_the_whole_session() {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let (session, _request, control) = session(&clock);
    drop(control);
    let refused = session.control(Verb::Grant, Scope::default(), vec![0; 101], PROMPT);
    assert!(refused.is_err());
    assert!(!session.alive(), "a lane failure ends the session");
    let later = session.call(Verb::GuestStart, Scope::default(), Vec::new(), PROMPT, None);
    assert!(later.is_err(), "no request is sent on a failed session");
}

#[test]
fn a_renewal_refused_by_the_actor_is_an_error() {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let (session, _request, mut control) = session(&clock);
    let registry = GrantRegistry::new(EPOCH).unwrap();
    let issued = grant(&registry, &clock);
    let control_clock = Arc::clone(&clock);
    let actor = thread::spawn(move || {
        let renewal = control.read(&control_clock);
        control.reply(&renewal, Verb::Refused, Vec::new());
    });
    assert!(session.renew(&registry, issued.grant_id()).is_err());
    actor.join().unwrap();
    assert!(session.alive(), "a refusal is not a transport failure");
}

/// Fix 1/3 #6: each call installs its own fresh absolute deadline before its write, so a
/// second call made after the first call's timeout has elapsed still completes, on each lane.
#[test]
fn a_later_call_never_inherits_an_expired_deadline() {
    const SHORT: Duration = Duration::from_millis(300);
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let (session, mut request, mut control) = session(&clock);
    let actor_clock = Arc::clone(&clock);
    let actor = thread::spawn(move || {
        for _ in 0..2 {
            let call = request.read(&actor_clock);
            request.reply(&call, Verb::Status, b"\"Started\"".to_vec());
            let push = control.read(&actor_clock);
            control.reply(&push, Verb::Status, vec![1]);
        }
    });
    for round in 0..2 {
        if round == 1 {
            thread::sleep(SHORT * 2);
        }
        let (verb, _) = session
            .call(Verb::GuestStart, Scope::default(), Vec::new(), SHORT, None)
            .unwrap();
        assert_eq!(verb, Verb::Status, "request lane, round {round}");
        let (verb, body) = session
            .control(Verb::Grant, Scope::default(), vec![0; 101], SHORT)
            .unwrap();
        assert_eq!(
            (verb, body),
            (Verb::Status, vec![1]),
            "control lane, round {round}"
        );
    }
    actor.join().unwrap();
    assert!(session.alive());
}

/// A real socket passed to this test process by its parent, with the record and
/// registration that the service witness must independently corroborate.
impl ActorSession<'static> {
    pub(crate) fn witness_fixture(
        stream: UnixStream,
        pidfd: OwnedFd,
        files: (std::fs::File, std::fs::File),
        registered: PairFacts,
        record: &crate::service::linux_test_installed::actor::EnrollmentRecord,
    ) -> Self {
        let peer = stream.try_clone().unwrap().into();
        let lane = |stream, challenge| {
            Lane::new(
                PeerStream::local(stream).unwrap(),
                Session::new(Role::Service, binding(challenge)).unwrap(),
            )
        };
        let mut session = Self::assemble(
            lane(stream.try_clone().unwrap(), 1),
            lane(stream, 9),
            pidfd,
            Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap()),
            (EPOCH, registered.launch_id, registered.child.pid),
        );
        let mut enrolled = EPOCH.to_le_bytes().to_vec();
        enrolled.extend(registered.installation);
        enrolled.extend(b"owner");
        let role = |id, pid, ticks| issuer_ready::RoleId {
            id,
            birth: issuer_ready::birth_id(pid, ticks),
        };
        session.published = Some(Box::new(Published {
            peer,
            root: files.0.into(),
            pin: files.1.into(),
            record: record.encode().unwrap(),
            enrolled,
            stage: (registered.installation, "owner".into()),
            owner: registered.owner,
            registered,
            grant: record.grant(),
            readiness: issuer_ready::Session {
                transcript: [8; 32],
                service: role(
                    record.service.id,
                    record.service.pid,
                    record.service.start_ticks,
                ),
                actor: role(record.actor.id, record.actor.pid, record.actor.start_ticks),
                generation: 1,
                enrollment: record.enrollment,
                issuer_epoch: record.issuer_epoch,
                enrolled_epoch: EPOCH,
                writer_epoch: record.writer_epoch,
            },
        }));
        session
    }

    pub(crate) fn swap_witness_pidfd(&mut self, other: OwnedFd) -> OwnedFd {
        std::mem::replace(&mut self.pidfd, other)
    }

    pub(crate) fn cross_witness(&mut self, field: &str) {
        let facts = self.published.as_mut().unwrap();
        match field {
            "installation" => facts.stage.0[0] ^= 1,
            "principal" => {
                facts.stage.1 = if facts.stage.1 == "owner" {
                    "other".into()
                } else {
                    "owner".into()
                }
            }
            "grant" => facts.grant[0] ^= 1,
            _ => panic!("unknown witness field"),
        }
    }
}

impl ActorSession<'static> {
    /// Real authenticated request lane, scoped to a seeded guest ledger installation.
    pub(crate) fn records_fixture(
        installation: [u8; 16],
    ) -> (Arc<Self>, crate::vm::linux_installed::ActorChannel) {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
        let (service, actor, _control) = session(&clock);
        let binding = Binding {
            installation,
            ..binding(1)
        };
        lock(&service.request_lane).session = Session::new(Role::Service, binding).unwrap();
        let channel = crate::vm::linux_installed::ActorChannel::new(
            PeerStream::local(actor.stream).unwrap(),
            Session::new(Role::Actor, binding).unwrap(),
            clock,
        )
        .unwrap();
        (service, channel)
    }
}

/// ADR 0100 X06 contract 6: actor-loss containment is the adopted pair's own retirement.
/// Without a pair it refuses with no effect; a retirement that cannot prove containment (for
/// example a fenced drain that stays stalled) fails closed; a retirement that proves it,
/// however many intermediate timeouts it escalated through, returns `Ok`. Either way the
/// session ends and the pair is retired exactly once.
#[test]
fn actor_loss_containment_retires_the_adopted_pair_and_fails_closed_without_proof() {
    use crate::service::linux_test_installed::peer::registered::PairAuthority;
    use std::sync::atomic::AtomicUsize;

    struct Pair(Arc<AtomicUsize>, bool);

    impl PairAuthority for Pair {
        fn facts(&self) -> PairFacts {
            panic!("retirement reads no pair facts")
        }
        fn check_lane(&mut self, _: BorrowedFd<'_>, _: Instant) -> Result<OwnedFd> {
            anyhow::bail!("no lanes")
        }
        fn check_pidfd(&mut self, _: BorrowedFd<'_>) -> Result<()> {
            Ok(())
        }
        fn revalidate(&mut self, _: Instant) -> Result<()> {
            Ok(())
        }
        fn retire(&mut self) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            ensure!(self.1, "final drain unconfirmed");
            Ok(())
        }
    }

    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    for proven in [false, true] {
        let (service, _request, _control) = session(&clock);
        assert!(!service.lost(), "a live actor");
        assert!(service.contain_loss().is_err(), "no adopted pair");
        assert!(!service.lost(), "a refused containment has no effect");

        let retired = Arc::new(AtomicUsize::new(0));
        let pair: Box<dyn PairAuthority> = Box::new(Pair(Arc::clone(&retired), proven));
        service.adopt(Arc::new(Mutex::new(Some(pair))), None);
        assert!(
            !service.lost(),
            "an adopted pair without live authorization"
        );
        assert_eq!(service.contain_loss().is_ok(), proven);
        assert_eq!(retired.load(Ordering::SeqCst), 1);
        assert!(service.lost(), "the session ended");
        assert_eq!(service.contain_loss().is_ok(), proven, "shared outcome");
        assert_eq!(retired.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn supervisor_retires_on_idle_exit_or_ack_and_close_shares_the_real_drain_result() {
    use crate::service::linux_test_installed::peer::{
        generation::{self, GenerationReader, GenerationWriter, Revoked},
        registered::PairAuthority,
    };
    use crate::vm::linux_installed::{peer_reaped, with_peer_charge};
    use std::sync::atomic::AtomicUsize;

    struct Pair {
        writer: Arc<GenerationWriter>,
        reaps: Arc<AtomicUsize>,
        started: mpsc::Sender<()>,
        populated: mpsc::Receiver<()>,
    }

    impl PairAuthority for Pair {
        fn facts(&self) -> PairFacts {
            panic!("unexpected registration")
        }
        fn check_lane(&mut self, _: BorrowedFd<'_>, _: Instant) -> Result<OwnedFd> {
            anyhow::bail!("no lanes")
        }
        fn check_pidfd(&mut self, _: BorrowedFd<'_>) -> Result<()> {
            Ok(())
        }
        fn revalidate(&mut self, _: Instant) -> Result<()> {
            Ok(())
        }
        fn retire(&mut self) -> Result<()> {
            generation::retire(Some(&self.writer), Duration::from_millis(60), || {
                self.reaps.fetch_add(1, Ordering::SeqCst);
                self.started.send(())?;
                self.populated.recv_timeout(PROMPT)?;
                Ok(())
            })
        }
    }

    for mode in 0_u8..3 {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
        let (mut service, _request, _control) = session(&clock);
        let generation = 0x3000 + u64::from(mode);
        let registration = [0x90 + mode; 16];
        with_peer_charge(registration, generation, |absence| {
            let (writer, fd) = GenerationWriter::create(generation).unwrap();
            let reader =
                GenerationReader::adopt(fd, writer.identity().unwrap(), generation).unwrap();
            let writer = Arc::new(writer);
            let holder = (mode == 2).then(|| reader.section().unwrap());
            let (started, kill) = mpsc::channel();
            let (empty, populated) = mpsc::channel();
            let reaps = Arc::<AtomicUsize>::default();
            let pair = Pair {
                writer: writer.clone(),
                reaps: reaps.clone(),
                started,
                populated,
            };
            let shared: SharedPair<'static> = Arc::new(Mutex::new(Some(Box::new(pair))));
            service.adopt(shared.clone(), None);
            let unique = Arc::get_mut(&mut service).unwrap();
            unique.pair.get_mut().unwrap().peer = Some((registration, generation));
            let mut child = std::process::Command::new("sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            unique.pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
            service.supervise(writer.clone()).unwrap();
            let start = Instant::now();
            if mode == 1 {
                assert_eq!(
                    writer.revoke(PROMPT, &mut || panic!("unexpected fence")),
                    Revoked::Acknowledged
                );
            } else {
                child.kill().unwrap();
            }
            kill.recv_timeout(PROMPT).unwrap();
            assert!(start.elapsed() < PROMPT);
            assert!(!service.alive());
            let other = service.clone();
            let closer = thread::spawn(move || other.close_checked());
            thread::sleep(Duration::from_millis(10));
            assert!(!closer.is_finished());
            assert!(shared.try_lock().unwrap().is_none());
            assert!(!peer_reaped(registration, generation));
            assert!(!absence());
            empty.send(()).unwrap();
            assert_eq!(closer.join().unwrap().is_ok(), mode != 2);
            assert_eq!(service.contain_loss().is_ok(), mode != 2);
            assert_eq!(peer_reaped(registration, generation), mode != 2);
            assert_eq!(absence(), mode != 2);
            assert_eq!(reaps.load(Ordering::SeqCst), 1);
            drop(holder);
            if mode == 1 {
                child.kill().unwrap();
            }
            child.wait().unwrap();
        });
    }
}

#[test]
fn request_lane_contention_consumes_the_enclosing_qualifier_budget() {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let (service, _request, _control) = session(&clock);
    let _busy = lock(&service.request_lane);
    let by = Instant::now() + Duration::from_millis(40);
    let result = service.call(
        Verb::QualifierStep,
        crate::vm::linux_installed::step_scope(),
        vec![],
        Duration::from_millis(40),
        None,
    );
    assert!(result.is_err());
    assert!(Instant::now() >= by && Instant::now() < by + PROMPT);
}
