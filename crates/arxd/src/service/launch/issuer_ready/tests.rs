//! Phase 2 (`issuer-ready`, records 10–11) over a fake in-memory `SOCK_SEQPACKET` wire with
//! a fixed fake monotonic clock: the bound happy path, every refusal, retirement on every
//! failure with cleanup errors propagated, and the join's one-shot spend.
#![forbid(unsafe_code)]

use super::*;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SUPERVISOR: Credentials = Credentials {
    pid: 400,
    uid: 0,
    gid: 0,
};
const ACTOR: Credentials = Credentials {
    pid: 401,
    uid: 1000,
    gid: 1001,
};
const NOW: u64 = 10_000;
const OPEN: u64 = NOW + 8_000;
const NONCE: Nonce = [0xc5; 32];

fn session() -> Session {
    Session {
        transcript: [0x7a; 32],
        service: RoleId {
            id: [0x49; 16],
            birth: birth_id(SUPERVISOR.pid, 9),
        },
        actor: RoleId {
            id: [0x5a; 16],
            birth: birth_id(ACTOR.pid, 77),
        },
        generation: 3,
        enrollment: [0xe1; 16],
        issuer_epoch: [0xe2; 16],
        enrolled_epoch: 0x1235,
        writer_epoch: [0x10; 16],
    }
}

fn view(s: &Session) -> ActorView {
    ActorView {
        transcript: s.transcript,
        service: s.service,
        actor: s.actor,
        generation: s.generation,
        enrolled_epoch: s.enrolled_epoch,
    }
}

fn bound() -> Bound {
    Bound {
        challenge: NONCE,
        session: session(),
        cutoff_ms: NOW + PHASE_LIMIT_MS,
    }
}

/// Both directions of one fake registration socket.
#[derive(Default)]
struct Wire {
    queues: Mutex<[VecDeque<Packet>; 2]>,
    ready: Condvar,
    hung: AtomicBool,
}

impl Wire {
    fn push(&self, to: usize, bytes: Vec<u8>, sender: Credentials, rights: usize) {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)[to].push_back(Packet {
            bytes,
            sender,
            rights,
        });
        self.ready.notify_all();
    }

    fn hang_up(&self) {
        self.hung.store(true, Ordering::SeqCst);
        self.ready.notify_all();
    }

    /// Delivers `records` to `to` and then, if `hang_up`, hangs up, all under one lock: a
    /// reader woken by the first record already sees every later one and the hangup, so no
    /// verification can finish between them.
    fn deliver(&self, to: usize, records: Vec<(Vec<u8>, Credentials, usize)>, hang_up: bool) {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        for (bytes, sender, rights) in records {
            queues[to].push_back(Packet {
                bytes,
                sender,
                rights,
            });
        }
        if hang_up {
            self.hung.store(true, Ordering::SeqCst);
        }
        drop(queues);
        self.ready.notify_all();
    }
}

/// One side's end: `me` is its inbox (0 supervisor, 1 actor).
struct End {
    wire: Arc<Wire>,
    me: usize,
    creds: Credentials,
    clock: Arc<AtomicU64>,
    peer_dead: Arc<AtomicBool>,
    expecting_challenge: bool,
    /// Advance the fake clock only once the receiver has fixed its deadline.
    advance_on_receive: Option<u64>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl End {
    fn new(wire: &Arc<Wire>, me: usize, creds: Credentials, clock: &Arc<AtomicU64>) -> Self {
        Self {
            wire: Arc::clone(wire),
            me,
            creds,
            clock: Arc::clone(clock),
            peer_dead: Arc::default(),
            expecting_challenge: false,
            advance_on_receive: None,
            sent: Arc::default(),
        }
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Channel for End {
    fn expect_challenge(&mut self) {
        assert_eq!(self.me, 1, "only the actor awaits record 10");
        assert!(!self.expecting_challenge, "one receive window");
        self.expecting_challenge = true;
    }

    fn receive(&mut self, cutoff_ms: u64) -> Result<Packet> {
        if let Some(now) = self.advance_on_receive.take() {
            self.clock.store(now, Ordering::SeqCst);
        }
        let wait = Instant::now() + Duration::from_secs(10);
        let mut queues = self
            .wire
            .queues
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            ensure!(
                self.clock.load(Ordering::SeqCst) < cutoff_ms,
                "receive cutoff"
            );
            if let Some(packet) = queues[self.me].pop_front() {
                return Ok(packet);
            }
            ensure!(!self.wire.hung.load(Ordering::SeqCst), "EOF");
            ensure!(Instant::now() < wait, "test wire stalled");
            queues = self
                .wire
                .ready
                .wait_timeout(queues, Duration::from_millis(5))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn send(&mut self, record: &[u8]) -> Result<()> {
        ensure!(!self.wire.hung.load(Ordering::SeqCst), "EPIPE");
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.to_vec());
        self.wire.push(1 - self.me, record.to_vec(), self.creds, 0);
        Ok(())
    }

    fn quiet(&mut self) -> Result<()> {
        let queues = self
            .wire
            .queues
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure!(
            !self.wire.hung.load(Ordering::SeqCst) && queues[self.me].is_empty(),
            "registration channel not quiet"
        );
        Ok(())
    }

    fn peer_live(&mut self) -> Result<()> {
        ensure!(!self.peer_dead.load(Ordering::SeqCst), "peer pidfd");
        Ok(())
    }

    fn now_ms(&mut self) -> Result<u64> {
        Ok(self.clock.load(Ordering::SeqCst))
    }
}

/// Counts of one side's checks and retirements.
#[derive(Clone, Default)]
struct Counts {
    rechecks: Arc<AtomicUsize>,
    retired: Arc<AtomicUsize>,
    /// Fail the n-th recheck (1-based); 0 never.
    fail_recheck: Arc<AtomicUsize>,
    cleanup_fails: Arc<AtomicBool>,
}

impl Counts {
    fn recheck(&self) -> Result<()> {
        let n = self.rechecks.fetch_add(1, Ordering::SeqCst) + 1;
        ensure!(
            self.fail_recheck.load(Ordering::SeqCst) != n,
            "cancelled or invalid"
        );
        Ok(())
    }

    fn retire(&self) -> Result<()> {
        self.retired.fetch_add(1, Ordering::SeqCst);
        ensure!(
            !self.cleanup_fails.load(Ordering::SeqCst),
            "reap incomplete"
        );
        Ok(())
    }

    fn retired(&self) -> usize {
        self.retired.load(Ordering::SeqCst)
    }
}

/// Runs inside the supervisor's n-th recheck (1-based), before it answers.
type DuringRecheck = Box<dyn FnMut(usize) + Send>;

struct Sup {
    end: End,
    nonce: Nonce,
    counts: Counts,
    /// The cutoff every recheck was bounded by.
    cutoffs: Vec<u64>,
    during: Option<DuringRecheck>,
}

impl SupervisorSide for Sup {
    fn channel(&mut self) -> Result<&mut dyn Channel> {
        Ok(&mut self.end)
    }
    fn nonce(&mut self) -> Result<Nonce> {
        Ok(self.nonce)
    }
    fn recheck(&mut self, cutoff_ms: u64) -> Result<()> {
        self.cutoffs.push(cutoff_ms);
        if let Some(during) = &mut self.during {
            during(self.cutoffs.len());
        }
        self.counts.recheck()
    }
    fn retire(&mut self) -> Result<()> {
        self.counts.retire()
    }
}

struct Act {
    end: End,
    /// The anchored record and live issuer scope this actor sees.
    issuer: Session,
    counts: Counts,
    confirmed: Arc<AtomicUsize>,
}

impl ActorSide for Act {
    fn channel(&mut self) -> Result<&mut dyn Channel> {
        Ok(&mut self.end)
    }
    fn revalidate(&mut self) -> Result<()> {
        self.counts.recheck()
    }
    fn confirm_issuer(&mut self, b: &Bound) -> Result<()> {
        self.confirmed.fetch_add(1, Ordering::SeqCst);
        let s = &b.session;
        ensure!(
            s.enrollment == self.issuer.enrollment
                && s.issuer_epoch == self.issuer.issuer_epoch
                && s.writer_epoch == self.issuer.writer_epoch
                && s.service == self.issuer.service
                && s.actor == self.issuer.actor,
            "issuer scope mismatch"
        );
        Ok(())
    }
    fn retire(&mut self) -> Result<()> {
        self.counts.retire()
    }
}

struct Rig {
    wire: Arc<Wire>,
    clock: Arc<AtomicU64>,
}

impl Rig {
    fn new() -> Self {
        Self {
            wire: Arc::default(),
            clock: Arc::new(AtomicU64::new(NOW)),
        }
    }

    fn sup(&self) -> Sup {
        Sup {
            end: End::new(&self.wire, 0, SUPERVISOR, &self.clock),
            nonce: NONCE,
            counts: Counts::default(),
            cutoffs: Vec::new(),
            during: None,
        }
    }

    fn act(&self) -> Act {
        Act {
            end: End::new(&self.wire, 1, ACTOR, &self.clock),
            issuer: session(),
            counts: Counts::default(),
            confirmed: Arc::default(),
        }
    }
}

fn enrolled() -> SupervisorPhase {
    let mut phase = SupervisorPhase::new();
    phase.enrolled().unwrap();
    phase
}

fn enrolled_actor(act: &mut Act, v: ActorView) -> ActorPhase {
    let mut phase = ActorPhase::new();
    phase.before_control(act).unwrap();
    phase.before_hello(act).unwrap();
    phase.enrolled(act, v).unwrap();
    phase
}

/// Runs the supervisor against `act` in a thread; returns both results.
fn exchange(
    rig: &Rig,
    sup: &mut Sup,
    mut act: Act,
    v: ActorView,
) -> (Result<IssuerReadyProof>, Result<Bound>, Act) {
    // The actor checks quiet before its control `Hello`, so before any record 10.
    let mut phase = enrolled_actor(&mut act, v);
    let actor = thread::spawn(move || {
        let answered = phase.answer(&mut act, SUPERVISOR);
        (answered, act)
    });
    let proof = enrolled().run(sup, &session(), ACTOR, OPEN);
    if proof.is_err() {
        rig.wire.hang_up();
    }
    let (answered, act) = actor.join().unwrap();
    (proof, answered, act)
}

#[test]
fn records_10_and_11_bind_every_field_and_mint_a_proof() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let act = rig.act();
    let (proof, answered, act) = exchange(&rig, &mut sup, act, view(&session()));
    let proof = proof.unwrap();
    let expected = Bound {
        challenge: NONCE,
        session: session(),
        cutoff_ms: (NOW + PHASE_LIMIT_MS).min(OPEN),
    };
    assert_eq!(*proof.bound(), expected);
    assert_eq!(answered.unwrap(), expected);
    let (ten, eleven) = (sup.end.sent(), act.end.sent());
    assert_eq!(ten.len(), 1, "exactly one record 10");
    assert_eq!(eleven.len(), 1, "exactly one record 11");
    assert_eq!(ten[0].len(), CHALLENGE_LEN);
    assert_eq!(eleven[0].len(), READY_LEN);
    assert_eq!(&ten[0][..HEADER], b"ARXL\x01\x0a\0\0");
    assert_eq!(&eleven[0][..HEADER], b"ARXL\x01\x0b\0\0");
    assert_eq!(decode_challenge(&ten[0]).unwrap(), expected);
    assert_eq!(
        decode_ready(&eleven[0]).unwrap(),
        (expected, ready_digest(&ten[0]))
    );
    assert_eq!(act.confirmed.load(Ordering::SeqCst), 1, "live issuer");
    assert_eq!(sup.counts.rechecks.load(Ordering::SeqCst), 2);
    assert_eq!(act.counts.rechecks.load(Ordering::SeqCst), 2);
    assert_eq!((sup.counts.retired(), act.counts.retired()), (0, 0));
}

#[test]
fn the_cutoff_is_fresh_and_capped_by_the_open_cutoff() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let mut act = rig.act();
    let mut phase = enrolled_actor(&mut act, view(&session()));
    let actor = thread::spawn(move || phase.answer(&mut act, SUPERVISOR));
    let open = NOW + 40;
    let proof = enrolled().run(&mut sup, &session(), ACTOR, open).unwrap();
    assert_eq!(proof.bound().cutoff_ms, open);
    assert_eq!(actor.join().unwrap().unwrap().cutoff_ms, open);

    // An already expired open cutoff sends nothing.
    let rig = Rig::new();
    let mut sup = rig.sup();
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, NOW)
        .unwrap_err();
    assert!(error.to_string().contains("open cutoff"), "{error}");
    assert!(sup.end.sent().is_empty());
    assert_eq!(sup.counts.retired(), 1);
}

#[test]
fn the_join_spends_only_this_sessions_unexpired_proof() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let (proof, _, _) = exchange(&rig, &mut sup, rig.act(), view(&session()));
    let proof = proof.unwrap();
    proof.check(&session(), NOW).unwrap();
    let bound = *proof.bound();
    assert_eq!(spend(proof, &session(), NOW).unwrap(), bound);

    let mut crossed = session();
    crossed.enrolled_epoch += 2;
    let mut other_generation = session();
    other_generation.generation += 1;
    for other in [crossed, other_generation] {
        let rig = Rig::new();
        let mut sup = rig.sup();
        let (proof, _, _) = exchange(&rig, &mut sup, rig.act(), view(&session()));
        let proof = proof.unwrap();
        assert!(proof.check(&other, NOW).is_err());
        let error = spend(proof, &other, NOW).unwrap_err();
        assert!(error.to_string().contains("another provisional session"));
    }

    let rig = Rig::new();
    let mut sup = rig.sup();
    let (proof, _, _) = exchange(&rig, &mut sup, rig.act(), view(&session()));
    let error = spend(proof.unwrap(), &session(), OPEN).unwrap_err();
    assert!(error.to_string().contains("expired"));
}

#[test]
fn record_10_before_control_enrolled_refuses_and_retires() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let error = SupervisorPhase::new()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    assert!(error.to_string().contains("before control Enrolled"));
    assert!(sup.end.sent().is_empty(), "no record 10");
    assert_eq!(sup.counts.retired(), 1);

    // The actor cannot answer before its control Enrolled either.
    let mut act = rig.act();
    let mut phase = ActorPhase::new();
    let error = phase.answer(&mut act, SUPERVISOR).unwrap_err();
    assert!(error.to_string().contains("before control Enrolled"));
    assert_eq!(act.counts.retired(), 1);

    // Nor accept Enrolled before checking its channel was quiet.
    let mut act = rig.act();
    assert!(
        ActorPhase::new()
            .enrolled(&mut act, view(&session()))
            .is_err()
    );
    assert_eq!(act.counts.retired(), 1);
}

#[test]
fn only_accepted_control_enrollment_opens_the_challenge_window() {
    let rig = Rig::new();
    let mut act = rig.act();
    let mut phase = ActorPhase::new();
    phase.before_control(&mut act).unwrap();
    phase.before_hello(&mut act).unwrap();
    assert!(!act.end.expecting_challenge);
    rig.wire.push(1, encode_challenge(&bound()), SUPERVISOR, 0);
    phase.enrolled(&mut act, view(&session())).unwrap();
    assert!(act.end.expecting_challenge);

    let mut act = rig.act();
    assert!(
        ActorPhase::new()
            .enrolled(&mut act, view(&session()))
            .is_err()
    );
    assert!(!act.end.expecting_challenge);
}

#[test]
fn an_early_record_10_waiting_before_the_control_hello_refuses() {
    let rig = Rig::new();
    rig.wire.push(1, encode_challenge(&bound()), SUPERVISOR, 0);
    let mut act = rig.act();
    let mut phase = ActorPhase::new();
    let error = phase.before_control(&mut act).unwrap_err();
    assert!(error.to_string().contains("before control Enrolled"));
    assert_eq!(act.counts.retired(), 1);
    assert!(phase.enrolled(&mut act, view(&session())).is_err());
    assert!(act.end.sent().is_empty());
}

/// Fix 1/3 #2: a record 10 queued after the quiet check before the control lane connected,
/// while the supervisor withheld that lane's preamble, is still early once the preamble
/// arrives: the check immediately before `Hello` refuses, so the actor never writes `Hello`,
/// never accepts control `Enrolled` and sends no record 11.
#[test]
fn an_early_record_10_queued_while_the_control_preamble_is_withheld_refuses() {
    let rig = Rig::new();
    let mut act = rig.act();
    let mut phase = ActorPhase::new();
    phase.before_control(&mut act).unwrap();
    rig.wire.push(1, encode_challenge(&bound()), SUPERVISOR, 0);
    let error = phase.before_hello(&mut act).unwrap_err();
    assert!(
        error.to_string().contains("before control Hello"),
        "{error}"
    );
    assert_eq!(act.counts.retired(), 1);
    assert!(phase.enrolled(&mut act, view(&session())).is_err());
    assert!(phase.answer(&mut act, SUPERVISOR).is_err());
    assert!(act.end.sent().is_empty(), "no record 11");
}

#[test]
fn the_check_before_the_control_hello_is_never_skipped() {
    let rig = Rig::new();
    let mut act = rig.act();
    assert!(
        ActorPhase::new().before_hello(&mut act).is_err(),
        "out of order"
    );
    assert_eq!(act.counts.retired(), 1);
    let mut act = rig.act();
    let mut phase = ActorPhase::new();
    phase.before_control(&mut act).unwrap();
    assert!(
        phase.enrolled(&mut act, view(&session())).is_err(),
        "Enrolled without the check before Hello"
    );
    assert_eq!(act.counts.retired(), 1);
}

/// Fix 1/3 #3: both supervisor rechecks are bounded by the Phase 2 cutoff, and a record or
/// a hangup that arrives while the last recheck waits (on the manager) refuses: the proof is
/// minted only with the channel still quiet after that recheck.
#[test]
fn a_record_or_hangup_during_the_last_recheck_refuses_the_proof() {
    for hang_up in [false, true] {
        let rig = Rig::new();
        let mut sup = rig.sup();
        let wire = Arc::clone(&rig.wire);
        sup.during = Some(Box::new(move |n| {
            if n == 2 {
                let stray = if hang_up {
                    Vec::new()
                } else {
                    vec![(good_ready(&encode_challenge(&bound())), ACTOR, 0)]
                };
                wire.deliver(0, stray, hang_up);
            }
        }));
        let (proof, _, _) = exchange(&rig, &mut sup, rig.act(), view(&session()));
        let error = proof.unwrap_err();
        assert!(
            error.to_string().contains("record after 11"),
            "{hang_up}: {error}"
        );
        assert_eq!(sup.counts.retired(), 1);
        let cutoff = (NOW + PHASE_LIMIT_MS).min(OPEN);
        assert_eq!(sup.cutoffs, vec![cutoff, cutoff], "bounded by the cutoff");
    }
}

#[test]
fn the_cutoff_passing_during_the_last_recheck_refuses_the_proof() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let clock = Arc::clone(&rig.clock);
    sup.during = Some(Box::new(move |n| {
        if n == 2 {
            clock.store(NOW + PHASE_LIMIT_MS, Ordering::SeqCst);
        }
    }));
    let (proof, _, _) = exchange(&rig, &mut sup, rig.act(), view(&session()));
    let error = proof.unwrap_err();
    assert!(error.to_string().contains("issuer-ready cutoff"), "{error}");
    assert_eq!(sup.counts.retired(), 1);
}

#[test]
fn an_unsolicited_actor_record_before_10_refuses_without_sending() {
    let rig = Rig::new();
    let record = encode_ready(&bound(), &encode_challenge(&bound()));
    rig.wire.push(0, record, ACTOR, 0);
    let mut sup = rig.sup();
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    assert!(error.to_string().contains("unsolicited"), "{error}");
    assert!(sup.end.sent().is_empty());
    assert_eq!(sup.counts.retired(), 1);
}

#[test]
fn issuer_ready_is_one_shot_on_both_sides() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let mut act = rig.act();
    let mut phase = enrolled_actor(&mut act, view(&session()));
    let actor = thread::spawn(move || {
        phase.answer(&mut act, SUPERVISOR).unwrap();
        let again = phase.answer(&mut act, SUPERVISOR).unwrap_err();
        (
            again.to_string(),
            act.counts.retired(),
            act.end.sent().len(),
        )
    });
    let mut phase = enrolled();
    phase.run(&mut sup, &session(), ACTOR, OPEN).unwrap();
    let again = phase.run(&mut sup, &session(), ACTOR, OPEN).unwrap_err();
    assert!(again.to_string().contains("one-shot"));
    assert_eq!(sup.end.sent().len(), 1, "no second record 10");
    assert_eq!(sup.counts.retired(), 1);
    let (error, retired, sent) = actor.join().unwrap();
    assert!(error.contains("one-shot"));
    assert_eq!((retired, sent), (1, 1));
}

/// The supervisor against a scripted actor that answers record 10 with `reply(record 10)`.
fn scripted(
    reply: impl FnOnce(&[u8]) -> Vec<(Vec<u8>, Credentials, usize)> + Send + 'static,
) -> (anyhow::Error, Sup) {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let wire = Arc::clone(&rig.wire);
    let script = thread::spawn(move || {
        let mut end = End::new(&wire, 1, ACTOR, &Arc::new(AtomicU64::new(NOW)));
        let ten = end.receive(u64::MAX).unwrap();
        wire.deliver(0, reply(&ten.bytes), false);
    });
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    script.join().unwrap();
    (error, sup)
}

fn good_ready(ten: &[u8]) -> Vec<u8> {
    encode_ready(&decode_challenge(ten).unwrap(), ten)
}

#[test]
fn a_duplicate_or_trailing_record_after_11_refuses() {
    let (error, sup) = scripted(|ten| {
        let r = good_ready(ten);
        vec![(r.clone(), ACTOR, 0), (r, ACTOR, 0)]
    });
    assert!(error.to_string().contains("record after 11"), "{error}");
    assert_eq!(sup.counts.retired(), 1);
    let (error, _) = scripted(|ten| vec![(good_ready(ten), ACTOR, 0), (vec![0], ACTOR, 0)]);
    assert!(error.to_string().contains("record after 11"), "{error}");
}

#[test]
fn record_11_from_any_other_sender_or_with_rights_refuses() {
    let others = [
        Credentials { pid: 402, ..ACTOR },
        Credentials { uid: 0, ..ACTOR },
        Credentials { gid: 0, ..ACTOR },
        SUPERVISOR,
    ];
    for sender in others {
        let (error, sup) = scripted(move |ten| vec![(good_ready(ten), sender, 0)]);
        assert!(error.to_string().contains("sender"), "{sender:?}: {error}");
        assert_eq!(sup.counts.retired(), 1);
    }
    for rights in [1, 2] {
        let (error, _) = scripted(move |ten| vec![(good_ready(ten), ACTOR, rights)]);
        assert!(error.to_string().contains("rights"), "{error}");
    }
}

#[test]
fn a_malformed_record_11_refuses() {
    let (error, _) = scripted(|ten| {
        let mut r = good_ready(ten);
        r.pop();
        vec![(r, ACTOR, 0)]
    });
    assert!(error.to_string().contains("length"), "truncated: {error}");
    for (at, label) in [(0, "magic"), (4, "version"), (5, "kind"), (6, "reserved")] {
        let (error, _) = scripted(move |ten| {
            let mut r = good_ready(ten);
            r[at] ^= 1;
            vec![(r, ACTOR, 0)]
        });
        assert!(error.to_string().contains("header"), "{label}: {error}");
    }
    // Record 10's own bytes echoed back are not record 11.
    let (error, _) = scripted(|ten| vec![(ten.to_vec(), ACTOR, 0)]);
    assert!(error.to_string().contains("length"), "{error}");
}

/// Every bound field, flipped one at a time.
type Mutation = (&'static str, fn(&mut Bound));

fn mutations() -> Vec<Mutation> {
    vec![
        ("challenge", |b| b.challenge[0] ^= 1),
        ("transcript", |b| b.session.transcript[0] ^= 1),
        ("service id", |b| b.session.service.id[0] ^= 1),
        ("service birth", |b| b.session.service.birth[0] ^= 1),
        ("actor id", |b| b.session.actor.id[0] ^= 1),
        ("actor birth", |b| b.session.actor.birth[0] ^= 1),
        ("generation", |b| b.session.generation += 1),
        ("enrollment", |b| b.session.enrollment[0] ^= 1),
        ("issuer", |b| b.session.issuer_epoch[0] ^= 1),
        ("session epoch", |b| b.session.enrolled_epoch += 2),
        ("P1 epoch", |b| b.session.writer_epoch[0] ^= 1),
        ("cutoff", |b| b.cutoff_ms -= 1),
    ]
}

#[test]
fn record_11_must_echo_every_field_and_the_digest() {
    for (label, mutate) in mutations() {
        let (error, sup) = scripted(move |ten| {
            let mut b = decode_challenge(ten).unwrap();
            mutate(&mut b);
            vec![(encode_ready(&b, ten), ACTOR, 0)]
        });
        assert!(error.to_string().contains("binding"), "{label}: {error}");
        assert_eq!(sup.counts.retired(), 1);
    }
    let (error, _) = scripted(|ten| {
        let mut r = good_ready(ten);
        let last = r.len() - 1;
        r[last] ^= 1;
        vec![(r, ACTOR, 0)]
    });
    assert!(error.to_string().contains("binding"), "digest: {error}");
}

/// The actor against `record` (or a mutated binding) sent as record 10 by `sender`.
fn actor_refuses(records: Vec<(Vec<u8>, Credentials, usize)>, act: Option<Act>) -> (String, Act) {
    let rig = Rig::new();
    let mut act = act.unwrap_or_else(|| rig.act());
    act.end.wire = Arc::clone(&rig.wire);
    act.end.clock = Arc::clone(&rig.clock);
    let mut phase = enrolled_actor(&mut act, view(&session()));
    for (bytes, sender, rights) in records {
        rig.wire.push(1, bytes, sender, rights);
    }
    let error = phase.answer(&mut act, SUPERVISOR).unwrap_err();
    assert!(act.end.sent().is_empty(), "no record 11");
    assert_eq!(act.counts.retired(), 1, "retired");
    (error.to_string(), act)
}

#[test]
fn record_10_from_any_other_sender_or_with_rights_refuses() {
    let ten = encode_challenge(&bound());
    let others = [
        Credentials {
            pid: 402,
            ..SUPERVISOR
        },
        Credentials {
            uid: 1000,
            ..SUPERVISOR
        },
        Credentials {
            gid: 1001,
            ..SUPERVISOR
        },
        ACTOR,
    ];
    for sender in others {
        let (error, _) = actor_refuses(vec![(ten.clone(), sender, 0)], None);
        assert!(error.contains("sender"), "{sender:?}: {error}");
    }
    let (error, _) = actor_refuses(vec![(ten.clone(), SUPERVISOR, 1)], None);
    assert!(error.contains("rights"), "{error}");
    let mut short = ten;
    short.pop();
    let (error, _) = actor_refuses(vec![(short, SUPERVISOR, 0)], None);
    assert!(error.contains("length"), "{error}");
}

#[test]
fn record_10_must_match_this_registration_and_the_live_issuer() {
    for (label, mutate) in mutations() {
        // A fresh challenge and a slightly earlier cutoff are both still valid record 10s
        // (the cutoff has its own test); every other field must match.
        if matches!(label, "challenge" | "cutoff") {
            continue;
        }
        let mut b = bound();
        mutate(&mut b);
        let (error, act) = actor_refuses(vec![(encode_challenge(&b), SUPERVISOR, 0)], None);
        let issuer = matches!(label, "enrollment" | "issuer" | "P1 epoch");
        let expected = if issuer {
            "issuer scope"
        } else {
            "record 10 binding"
        };
        assert!(error.contains(expected), "{label}: {error}");
        assert_eq!(
            act.confirmed.load(Ordering::SeqCst),
            usize::from(issuer),
            "{label}: the live issuer is compared only after the registration view"
        );
    }
    let mut b = bound();
    b.challenge = [0; 32];
    let (error, _) = actor_refuses(vec![(encode_challenge(&b), SUPERVISOR, 0)], None);
    assert!(error.contains("binding"), "zero challenge: {error}");
}

#[test]
fn record_10_needs_a_fresh_bounded_cutoff() {
    for cutoff in [NOW, NOW - 1, NOW + PHASE_LIMIT_MS + 1, u64::MAX] {
        let b = Bound {
            cutoff_ms: cutoff,
            ..bound()
        };
        let (error, _) = actor_refuses(vec![(encode_challenge(&b), SUPERVISOR, 0)], None);
        assert!(error.contains("cutoff"), "{cutoff}: {error}");
    }
}

#[test]
fn a_duplicate_record_10_refuses_before_any_ack() {
    let ten = encode_challenge(&bound());
    let (error, act) = actor_refuses(
        vec![(ten.clone(), SUPERVISOR, 0), (ten, SUPERVISOR, 0)],
        None,
    );
    assert!(error.contains("record after 10"), "{error}");
    assert_eq!(act.confirmed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_paused_actor_times_out_and_retires() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    // The actor never answers. Advance time only after record 10 was sent.
    sup.end.advance_on_receive = Some(OPEN);
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    assert!(error.to_string().contains("cutoff"), "{error}");
    assert_eq!(sup.end.sent().len(), 1);
    assert_eq!(sup.counts.retired(), 1);

    // A record 11 that arrives only at the cutoff is late, however valid.
    let rig = Rig::new();
    let mut sup = rig.sup();
    let (wire, clock) = (Arc::clone(&rig.wire), Arc::clone(&rig.clock));
    let late = thread::spawn(move || {
        let mut end = End::new(&wire, 1, ACTOR, &Arc::new(AtomicU64::new(NOW)));
        let ten = end.receive(u64::MAX).unwrap();
        clock.store(
            decode_challenge(&ten.bytes).unwrap().cutoff_ms,
            Ordering::SeqCst,
        );
        wire.push(0, good_ready(&ten.bytes), ACTOR, 0);
    });
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    late.join().unwrap();
    assert!(error.to_string().contains("cutoff"), "{error}");

    // The actor waits for record 10 only until its own phase limit.
    let rig = Rig::new();
    let mut act = rig.act();
    let mut phase = enrolled_actor(&mut act, view(&session()));
    act.end.advance_on_receive = Some(NOW + PHASE_LIMIT_MS);
    let error = phase.answer(&mut act, SUPERVISOR).unwrap_err();
    assert!(error.to_string().contains("cutoff"), "{error}");
    assert_eq!(act.counts.retired(), 1);
}

#[test]
fn cancellation_or_a_failed_recheck_at_either_point_retires() {
    for n in [1, 2] {
        let rig = Rig::new();
        let mut sup = rig.sup();
        sup.counts.fail_recheck.store(n, Ordering::SeqCst);
        let act = rig.act();
        let (proof, _, _) = exchange(&rig, &mut sup, act, view(&session()));
        let error = proof.unwrap_err();
        assert!(error.to_string().contains("cancelled"), "{n}: {error}");
        assert_eq!(sup.counts.retired(), 1);
        assert_eq!(sup.end.sent().len(), usize::from(n == 2), "{n}");
    }
    for n in [1, 2] {
        let rig = Rig::new();
        let act = rig.act();
        act.counts.fail_recheck.store(n, Ordering::SeqCst);
        let (error, act) =
            actor_refuses(vec![(encode_challenge(&bound()), SUPERVISOR, 0)], Some(act));
        assert!(error.contains("cancelled"), "{n}: {error}");
        assert_eq!(act.confirmed.load(Ordering::SeqCst), usize::from(n == 2));
    }
}

#[test]
fn hangup_or_a_lost_peer_before_or_after_the_ack_retires() {
    // EOF before record 11.
    let rig = Rig::new();
    let mut sup = rig.sup();
    let wire = Arc::clone(&rig.wire);
    let hang = thread::spawn(move || {
        let mut end = End::new(&wire, 1, ACTOR, &Arc::new(AtomicU64::new(NOW)));
        end.receive(u64::MAX).unwrap();
        wire.hang_up();
    });
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    hang.join().unwrap();
    assert!(error.to_string().contains("EOF"), "{error}");
    assert_eq!(sup.counts.retired(), 1);

    // Hangup right after record 11, before it is verified.
    let rig = Rig::new();
    let mut sup = rig.sup();
    let wire = Arc::clone(&rig.wire);
    let hang = thread::spawn(move || {
        let mut end = End::new(&wire, 1, ACTOR, &Arc::new(AtomicU64::new(NOW)));
        let ten = end.receive(u64::MAX).unwrap();
        wire.deliver(0, vec![(good_ready(&ten.bytes), ACTOR, 0)], true);
    });
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    hang.join().unwrap();
    assert!(error.to_string().contains("record after 11"), "{error}");
    assert_eq!(sup.counts.retired(), 1);

    // The actor's original pidfd lost while record 11 is verified.
    let rig = Rig::new();
    let mut sup = rig.sup();
    let (wire, dead) = (Arc::clone(&rig.wire), Arc::clone(&sup.end.peer_dead));
    let lost = thread::spawn(move || {
        let mut end = End::new(&wire, 1, ACTOR, &Arc::new(AtomicU64::new(NOW)));
        let ten = end.receive(u64::MAX).unwrap();
        dead.store(true, Ordering::SeqCst);
        wire.push(0, good_ready(&ten.bytes), ACTOR, 0);
    });
    let error = enrolled()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err();
    lost.join().unwrap();
    assert!(error.to_string().contains("peer pidfd"), "{error}");

    // The supervisor's original pidfd lost before the actor acknowledges.
    let rig = Rig::new();
    let act = rig.act();
    act.end.peer_dead.store(true, Ordering::SeqCst);
    let (error, _) = actor_refuses(vec![(encode_challenge(&bound()), SUPERVISOR, 0)], Some(act));
    assert!(error.contains("peer pidfd"), "{error}");
}

#[test]
fn a_failed_cleanup_is_reported_with_the_refusal() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    sup.counts.cleanup_fails.store(true, Ordering::SeqCst);
    let error = SupervisorPhase::new()
        .run(&mut sup, &session(), ACTOR, OPEN)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("before control Enrolled") && error.contains("reap incomplete"),
        "{error}"
    );
    let act = rig.act();
    act.counts.cleanup_fails.store(true, Ordering::SeqCst);
    let (error, _) = actor_refuses(vec![(vec![1], SUPERVISOR, 0)], Some(act));
    assert!(
        error.contains("sender") && error.contains("reap incomplete"),
        "{error}"
    );
}

#[test]
fn an_incoherent_session_is_never_challenged() {
    let rig = Rig::new();
    let mut sup = rig.sup();
    let mut s = session();
    s.actor = s.service;
    let error = enrolled().run(&mut sup, &s, ACTOR, OPEN).unwrap_err();
    assert!(error.to_string().contains("session facts"));
    assert!(sup.end.sent().is_empty());
    for zero in [
        Session {
            generation: 0,
            ..session()
        },
        Session {
            enrolled_epoch: 0,
            ..session()
        },
        Session {
            writer_epoch: [0; 16],
            ..session()
        },
    ] {
        assert!(!zero.coherent());
    }
    let rig = Rig::new();
    let mut sup = rig.sup();
    sup.nonce = [0; 32];
    assert!(enrolled().run(&mut sup, &session(), ACTOR, OPEN).is_err());
    assert!(sup.end.sent().is_empty());
}

#[test]
fn the_codec_is_exact() {
    let ten = encode_challenge(&bound());
    assert_eq!(decode_challenge(&ten).unwrap(), bound());
    assert!(decode_ready(&ten).is_err(), "record 10 is not record 11");
    let mut long = ten.clone();
    long.push(0);
    assert!(decode_challenge(&long).is_err());
    assert!(decode_challenge(&ten[..HEADER]).is_err());
    let eleven = encode_ready(&bound(), &ten);
    assert!(decode_challenge(&eleven).is_err());
    assert_eq!(
        decode_ready(&eleven).unwrap(),
        (bound(), ready_digest(&ten))
    );
    assert_ne!(ready_digest(&ten), ready_digest(&long));
    assert_eq!((CHALLENGE_LEN, READY_LEN, MAX_LEN), (208, 240, 240));
    assert_eq!(birth_id(1, 2)[..12], [1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
}
