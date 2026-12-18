//! Live service–actor authority (F-3 §2, alignment §4.5; ADR 0101 (c), A and P2, D2-2 C3):
//! the service end of the authenticated private actor route.
//!
//! The service binds `service/actor.sock` (enrolled-UID ACL, `SO_PASSCRED` armed before
//! `listen`) and accepts only the lanes of one registered M1 pair. Every accepted lane is
//! authenticated by the pair **before any protocol byte**: `SO_PASSCRED` was inherited from
//! the listener, the peer's `SO_PEERCRED` and original `SO_PEERPIDFD` are the registered
//! birth child as the owner (the lane retains that pidfd), the manager confirms both
//! original handles of the registered `arxd.service` invocation, and the pair's census holds.
//! No PID is reopened and no cross-UID procfs is read. Every later span on every lane must
//! carry exactly the original child's credentials. The request lane's deadline is capped
//! at the provisional window as soon as it is accepted.
//!
//! The session binding carries the registered **launch ID** (never the manager invocation),
//! so a `Hello` from anything else fails `Session::accept` and nothing is minted. The
//! provisional P2 publication then writes `owner-enrollment.v1` (0440, 364 bytes) only while
//! the live deployment still names the original nonzero P1 writer epoch, the pair is valid,
//! the open is not cancelled and the provisional window holds, and re-checks the same before
//! the request lane's `Enrolled` and after the authority and control lanes, before the
//! control lane's `Enrolled`. `Hello` must carry the default scope. The grant-only
//! `ARXAUTH1` responder is armed before that last `Enrolled` and serves only after it was
//! written. It carries the live session source (the shared registered pair, the opening's
//! **original** stop state, shared and never copied or relayed, and its own latch): at
//! **receipt** of each exact request and again **before queueing** its reply, the opening
//! must not be stopped and the pair must pass a fresh manager check and census (generation
//! included) with the lane's retained original peer pidfd, all inside
//! `min(expiry, first byte + 2 s)`. A stop is visible to both checks the moment it is set.
//! An idle responder observes a stop within one slice and re-reads it before taking a
//! request it was woken for.
//!
//! Phase 2 (`issuer-ready`, records 10–11, D2-2 C5) then runs over the pair's retained
//! registration channel ([`ActorRoute::issuer_ready`]) while the responder serves the
//! actor's bounded issuer-open grant reads, and mints an `IssuerReadyProof` bound to this
//! provisional session and generation. The join ([`ActorRoute::join`], D2-2 PR D) spends
//! that proof only together with the B2 service witness taken over the same assembled
//! session, before any slot, grant, route, heartbeat or dispatch publication; any failure
//! retires everything. The shipping record gates publication. Every kernel, manager
//! and ACL path is **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    actor::{EnrollmentRecord, PREAMBLE, RecordInvocation, binding_from_preamble},
    clock::PairedClock,
    filesystem::{ListenerCustody, PublishedEnrollment},
    peer::{
        AUTH_PAYLOAD, AUTH_REQUEST, EXCHANGE_LIMIT, Latch, VERB_GRANT, auth_reply, grant_request,
        lock_until,
        registered::{PairAuthority, PairFacts, accept_lane, socket_live},
        shortened,
        wire::PeerStream,
    },
    protocol::{Frame, Role, Scope, Session, Verb, read_frame, write_frame},
    session::Lane,
};
use crate::service::launch::issuer_ready::{Channel, JoinExpired, SupervisorPhase};
use anyhow::{Context, Result, anyhow, bail, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    io::{Read, Write},
    os::{
        fd::AsFd,
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ScopedJoinHandle},
    time::{Duration, Instant},
};

pub(crate) const IO_DEADLINE: Duration = Duration::from_secs(5);
/// How long the service waits for the registered actor's first connection.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(30);
/// The provisional P2 window: publication through the control `Enrolled`, and the longest
/// the gated grant responder idles.
pub(crate) const PROVISIONAL: Duration = Duration::from_secs(10);
const WINDOW_EXPIRED: JoinExpired = JoinExpired("provisional window expired");
const PRINCIPAL_MAX: usize = 256;
const GATE_SLICE: Duration = Duration::from_millis(1);
/// The longest an idle responder waits between observations of the stop state.
const IDLE_SLICE: Duration = Duration::from_millis(10);
/// The bound on taking the shared pair for its own retirement.
const RETIRE_DEADLINE: Duration = Duration::from_secs(5);

/// The registered pair, shared by the provisional session and its grant responder.
pub(super) type SharedPair<'c> = Arc<Mutex<Option<Box<dyn PairAuthority + 'c>>>>;

/// Runs `f` on the shared pair, taken before the absolute `until` (a poisoned pair refuses).
fn with_pair<T>(
    pair: &SharedPair<'_>,
    until: Instant,
    f: impl FnOnce(&mut dyn PairAuthority) -> Result<T>,
) -> Result<T> {
    let mut held = lock_until(pair, until)?;
    f(held.as_deref_mut().context("registered pair retired")?)
}

/// Retires the shared pair. Retirement kills, so a poisoned pair is still retired, and the
/// poison is reported with the outcome.
pub(super) fn retire_pair(pair: &SharedPair<'_>) -> Result<()> {
    let (claimed, lock_error) = match lock_until(pair, Instant::now() + RETIRE_DEADLINE) {
        Ok(mut held) => (held.take(), None),
        Err(error) => {
            let mut held = pair
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (held.take(), Some(error))
        }
    };
    // The grant responder now sees a retired pair. Joining the watcher must
    // never hold the mutex that protects its authority.
    let mut owner = claimed.context("registered pair already retired")?;
    let result = owner.retire();
    match lock_error {
        None => result,
        Some(error) => Err(with_cleanup(error.context("registered pair lock"), result)),
    }
}

/// A refusal with its cleanup outcome: a cleanup failure is attached, never dropped.
pub(crate) fn with_cleanup(error: anyhow::Error, cleanup: Result<()>) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => error.context(format!("cleanup failed: {cleanup:#}")),
    }
}

/// Both cleanup outcomes, the first failure carrying the second.
pub(super) fn both(first: Result<()>, second: Result<()>) -> Result<()> {
    match (first, second) {
        (Ok(()), second) => second,
        (Err(first), second) => Err(with_cleanup(first, second)),
    }
}

/// The live deployment facts P2 publication binds: the P1 writer epoch, policy generation
/// and workload policy, as `deployment.current(None)` reports them now.
pub(crate) type DeploymentNow = ([u8; 16], u64, [u8; 32]);

/// The service's own facts recorded into `owner-enrollment.v1`. The pair supplies the
/// service and actor identities.
#[derive(Clone)]
pub(crate) struct RouteConfig {
    pub(crate) owner: (u32, u32),
    pub(crate) installation: [u8; 16],
    pub(crate) boot: [u8; 16],
    pub(crate) principal: String,
    /// The original nonzero P1 writer epoch.
    pub(crate) writer_epoch: [u8; 16],
    pub(crate) policy_generation: u64,
    pub(crate) workload_policy: [u8; 32],
    pub(crate) service_ids: (u32, u32),
}

fn random16() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|e| anyhow!("random: {e}"))?;
    id[0] |= 1;
    Ok(id)
}

fn ino(ino: u64) -> [u8; 16] {
    u128::from(ino).to_le_bytes()
}

/// The enrollment record of one registered pair: the supervisor and the actor (whose
/// invocation is the registered launch ID) at their registered births.
fn pair_record(cfg: &RouteConfig, f: &PairFacts) -> Result<EnrollmentRecord> {
    ensure!(
        f.launch_id != f.invocation,
        "launch ID equals the manager invocation"
    );
    Ok(EnrollmentRecord {
        owner: cfg.owner,
        peer: random16()?,
        session: random16()?,
        enrollment: random16()?,
        issuer_epoch: random16()?,
        service: RecordInvocation {
            id: f.invocation,
            pid: f.supervisor_pid,
            start_ticks: f.supervisor_start,
            image: (f.supervisor_image.0, ino(f.supervisor_image.1)),
        },
        actor: RecordInvocation {
            id: f.launch_id,
            pid: f.child.pid,
            start_ticks: f.child_start,
            image: (f.child_image.0, ino(f.child_image.1)),
        },
        namespaces: [
            cfg.boot,
            ino(f.namespaces[0].1),
            ino(f.namespaces[1].1),
            ino(f.namespaces[2].1),
            ino(f.namespaces[3].1),
        ],
        policy_generation: cfg.policy_generation,
        workload_policy: cfg.workload_policy,
        writer_epoch: cfg.writer_epoch,
        service_ids: cfg.service_ids,
    })
}

/// The bound owner-only actor listener under the installed root.
pub(crate) struct ActorRoute {
    listener: Option<UnixListener>,
    custody: Arc<Mutex<ListenerCustody>>,
    cfg: RouteConfig,
    clock: Arc<PairedClock>,
}

impl ActorRoute {
    pub(crate) fn bind(
        base: &Path,
        state: &Path,
        cfg: RouteConfig,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        let custody = ListenerCustody::installed(base, state, cfg.owner)?;
        Self::bind_in(custody, cfg, clock)
    }

    fn bind_in(
        mut custody: ListenerCustody,
        cfg: RouteConfig,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        ensure!(cfg.owner.0 != 0 && cfg.owner.1 != 0, "actor route owner");
        ensure!(
            !cfg.principal.is_empty() && cfg.principal.len() <= PRINCIPAL_MAX,
            "principal"
        );
        let listener = match custody.bind() {
            Ok(listener) => listener,
            Err(error) => {
                custody
                    .retire_leaf()
                    .context("listener cleanup incomplete after bind failure")?;
                return Err(error);
            }
        };
        Ok(Self {
            listener: Some(listener),
            custody: Arc::new(Mutex::new(custody)),
            cfg,
            clock,
        })
    }

    /// Registration and the route retain the same installation lock. Neither
    /// holds the mutex across peer I/O or when acquiring the pair lock.
    pub(super) fn listener_custody(&self) -> Arc<Mutex<ListenerCustody>> {
        Arc::clone(&self.custody)
    }

    pub(crate) fn retire(&mut self) -> Result<()> {
        drop(self.listener.take());
        lock_until(&self.custody, Instant::now() + IO_DEADLINE)?.retire_leaf()
    }

    fn now(&self) -> Result<u64> {
        Ok(self.clock.sample()?.release().monotonic_ms)
    }

    /// The next connection before `until`.
    fn next_connection(&self, until: Instant, stop: &AtomicBool) -> Result<UnixStream> {
        let listener = self.listener.as_ref().context("actor listener retired")?;
        loop {
            ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let left = until.saturating_duration_since(Instant::now());
                    ensure!(!left.is_zero(), "actor accept deadline");
                    let slice = Timespec::try_from(left.min(Duration::from_millis(100)))?;
                    let mut fds = [PollFd::from_borrowed_fd(listener.as_fd(), PollFlags::IN)];
                    match poll(&mut fds, Some(&slice)) {
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(e) => return Err(std::io::Error::from(e).into()),
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// One lane of the registered pair, authenticated before any byte within `until`.
    fn accept_lane(
        &self,
        pair: &SharedPair<'_>,
        until: Instant,
        stop: &AtomicBool,
    ) -> Result<PeerStream> {
        let stream = self.next_connection(until, stop)?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(IO_DEADLINE))?;
        stream.set_write_timeout(Some(IO_DEADLINE))?;
        with_pair(pair, until, |pair| accept_lane(pair, stream, until))
    }

    /// Writes a fresh preamble and accepts exactly the registered launch ID's `Hello`, with
    /// the default scope.
    fn greet(&self, stream: &mut PeerStream, launch_id: [u8; 16]) -> Result<(Session, Frame)> {
        let mut pre = [0; PREAMBLE];
        pre[..16].copy_from_slice(&random16()?);
        pre[16..32].copy_from_slice(&self.cfg.installation);
        pre[32..].copy_from_slice(&self.cfg.boot);
        stream.write_all(&pre)?;
        let mut session = Session::new(Role::Service, binding_from_preamble(&pre, launch_id))?;
        let hello = read_frame(stream)?;
        session.accept(&hello, self.now()?)?;
        ensure!(
            hello.verb == Verb::Hello && hello.body.is_empty(),
            "actor did not say Hello"
        );
        ensure!(hello.scope == Scope::default(), "Hello carries a scope");
        Ok((session, hello))
    }

    /// The publication preconditions, re-checked at every P2 point: not cancelled, inside
    /// the provisional window, the live deployment still the original P1 writer epoch and
    /// policy, and the pair (manager and census) still valid.
    fn still_valid(
        &self,
        pair: &SharedPair<'_>,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
        until: Instant,
    ) -> Result<()> {
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        ensure!(Instant::now() < until, WINDOW_EXPIRED);
        ensure!(
            deployment()?
                == (
                    self.cfg.writer_epoch,
                    self.cfg.policy_generation,
                    self.cfg.workload_policy
                ),
            "the P1 writer epoch or deployment changed"
        );
        with_pair(pair, until, |pair| pair.revalidate(until))?;
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        ensure!(Instant::now() < until, WINDOW_EXPIRED);
        Ok(())
    }

    /// Authenticates the registered pair's lanes, publishes the provisional P2 session and
    /// hands it to `then` for Phase 2 and the dual-proof join. The session's grant
    /// responder shares the opening's original `stop` state itself (no copy, relay or
    /// propagation delay), so a stop is visible to its next check at once. Any refusal
    /// retires the pair (its subtree is killed and drained); a refusal before the record
    /// leaves no record and mints nothing. Cleanup failures are returned with the refusal.
    /// The responder runs in the caller's scope so the pair can retain its exclusive
    /// listener custody borrow through retirement, even during unwinding.
    ///
    /// # Errors
    ///
    /// Any failed check, cancellation or deadline, or `then`'s.
    pub(crate) fn accept_registered<'c, T>(
        &self,
        scope: impl ResponderScope<'c>,
        pair: Box<dyn PairAuthority + 'c>,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &Arc<AtomicBool>,
        then: impl FnOnce(ProvisionalSession<'c>) -> Result<T>,
    ) -> Result<T> {
        let pair: SharedPair<'c> = Arc::new(Mutex::new(Some(pair)));
        match self.provisional(scope, &pair, deployment, stop) {
            Ok(session) => then(session),
            Err(error) => Err(with_cleanup(error, retire_pair(&pair))),
        }
    }

    fn provisional<'c>(
        &self,
        scope: impl ResponderScope<'c>,
        pair: &SharedPair<'c>,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &Arc<AtomicBool>,
    ) -> Result<ProvisionalSession<'c>> {
        let facts = with_pair(pair, Instant::now() + IO_DEADLINE, |pair| Ok(pair.facts()))?;
        ensure!(
            facts.coherent()
                && facts.owner == self.cfg.owner
                && facts.installation == self.cfg.installation
                && facts.boot == self.cfg.boot,
            "registered pair does not match the route"
        );
        ensure!(self.cfg.writer_epoch != [0; 16], "missing P1 writer epoch");
        let mut stream = self.accept_lane(pair, Instant::now() + ACCEPT_DEADLINE, stop)?;
        let until = Instant::now() + PROVISIONAL;
        // The accept deadline ends with the accept: the stream now runs on the window.
        stream.set_until(Some(until));
        let (mut session, hello) = self.greet(&mut stream, facts.launch_id)?;
        let record = pair_record(&self.cfg, &facts)?;
        let encoded = record.encode()?;
        self.still_valid(pair, deployment, stop, until)?;
        let enrollment = lock_until(&self.custody, until)?.publish(&encoded)?;
        self.still_valid(pair, deployment, stop, until)?;
        let epoch = u64::from_le_bytes(random16()?[..8].try_into()?) | 1;
        let mut body = epoch.to_le_bytes().to_vec();
        body.extend_from_slice(&self.cfg.installation);
        body.extend_from_slice(self.cfg.principal.as_bytes());
        let enrolled = session.next(
            Verb::Enrolled,
            hello.scope,
            hello.deadline_mono_ms,
            body.clone(),
        )?;
        let enrolled_body = body.clone();
        write_frame(&mut stream, &enrolled)?;
        let lanes = until.min(Instant::now() + IO_DEADLINE);
        let authority = self.accept_lane(pair, lanes, stop)?;
        let mut control = self.accept_lane(pair, lanes, stop)?;
        let (mut lane, hello) = self.greet(&mut control, facts.launch_id)?;
        let again = lane.next(Verb::Enrolled, hello.scope, hello.deadline_mono_ms, body)?;
        lock_until(&self.custody, until)?.verify_enrollment(&enrollment)?;
        self.still_valid(pair, deployment, stop, until)?;
        let source = GrantSource {
            pair: Arc::clone(pair),
            stop: Arc::clone(stop),
            latch: Latch::default(),
        };
        // The grant-only responder is armed before the control `Enrolled`, so the actor's
        // bounded issuer-open grant reads never wait on Phase 2 or P3.
        let responder = AuthorityLane::start(scope, authority, record.grant(), until, source)?;
        if let Err(error) = write_frame(&mut control, &again) {
            return Err(with_cleanup(error, responder.close()));
        }
        responder.open();
        let mut phase = SupervisorPhase::new();
        phase.enrolled()?;
        stream.set_until(None);
        control.set_until(None);
        Ok(ProvisionalSession {
            request: Some(Lane::new(stream, session)),
            control: Some(Lane::new(control, lane)),
            authority: Some(responder),
            enrollment,
            pair: Some(Arc::clone(pair)),
            record,
            enrolled: enrolled_body,
            epoch,
            until,
            phase: Some(phase),
            registration: None,
            ready: None,
        })
    }
}

impl Drop for ActorRoute {
    fn drop(&mut self) {
        if self.retire().is_err() {
            eprintln!("arxd: installed TEST listener cleanup incomplete");
        }
    }
}

/// The provisional P2 session of one registered pair: enrolled lanes, the published
/// record, the gated grant responder and its one-shot Phase 2. Only the dual-proof join
/// ([`ActorRoute::join`]) moves its lanes and pair into a joined session.
pub(crate) struct ProvisionalSession<'c> {
    request: Option<Lane>,
    control: Option<Lane>,
    authority: Option<AuthorityLane<'c>>,
    enrollment: PublishedEnrollment,
    pair: Option<SharedPair<'c>>,
    /// The published record's fields.
    record: EnrollmentRecord,
    /// The `Enrolled` body both lanes received.
    enrolled: Vec<u8>,
    /// The control-lane `Enrolled` session epoch.
    epoch: u64,
    /// The enclosing open (provisional window) cutoff.
    until: Instant,
    /// Taken by the one Phase 2 run.
    phase: Option<SupervisorPhase>,
    /// The retained registration channel, watched until retirement.
    registration: Option<Box<dyn Channel + Send>>,
    /// The session a verified record 11 bound.
    ready: Option<(crate::service::launch::issuer_ready::Session, Instant)>,
}

impl ProvisionalSession<'_> {
    /// Closes the responder (joining it), both lanes, releases the registration channel and
    /// then retires the pair (its subtree killed, drained and reaped). Idempotent; every
    /// outcome is returned.
    fn retire(&mut self) -> Result<()> {
        let responder = self.authority.take().map_or(Ok(()), AuthorityLane::close);
        for lane in [&self.request, &self.control].into_iter().flatten() {
            lane.shutdown();
        }
        self.registration = None;
        self.ready = None;
        let pair = self.pair.take().map_or(Ok(()), |pair| retire_pair(&pair));
        both(responder, pair)
    }
}

impl Drop for ProvisionalSession<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.retire() {
            eprintln!("arxd: provisional actor session cleanup incomplete: {error:#}");
        }
    }
}

/// Unread bytes (or a hangup) are waiting on `stream`.
fn pending(stream: &PeerStream) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(stream.as_fd(), PollFlags::IN)];
    !matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
}

/// The live session source the grant responder carries: the shared registered pair, the
/// opening's original stop state (the caller's own `Arc`, never a copy) and the
/// responder's own latch.
pub(super) struct GrantSource<'c> {
    pair: SharedPair<'c>,
    stop: Arc<AtomicBool>,
    latch: Latch,
}

impl GrantSource<'_> {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst) || self.latch.tripped()
    }

    /// One exchange boundary (receipt, then before queueing): not stopped, inside
    /// `cutoff`, and the pair passing a fresh manager check and census with the lane's
    /// retained original peer pidfd, all before `cutoff`. The stop state is read again
    /// after the pair check, so a stop set during it refuses this boundary.
    fn check(&self, stream: &PeerStream, cutoff: Instant) -> Result<()> {
        ensure!(!self.stopped(), "grant responder stopped");
        ensure!(Instant::now() < cutoff, "grant exchange cutoff");
        let peer = stream
            .peer_pidfd()
            .context("retained authority lane peer")?;
        with_pair(&self.pair, cutoff, |pair| {
            pair.revalidate(cutoff)?;
            pair.check_pidfd(peer)
        })?;
        ensure!(!self.stopped(), "grant responder stopped");
        ensure!(Instant::now() < cutoff, "grant exchange cutoff");
        Ok(())
    }
}

/// Waits for the first byte of the next request while observing the stop state and
/// `expiry` at least every [`IDLE_SLICE`]. `false` for a stop or expiry (a clean end),
/// including a stop set while the wait was woken by a request.
fn idle(stream: &PeerStream, expiry: Instant, source: &GrantSource<'_>) -> Result<bool> {
    loop {
        let left = expiry.saturating_duration_since(Instant::now());
        if source.stopped() || left.is_zero() {
            return Ok(false);
        }
        let slice = Timespec::try_from(left.min(IDLE_SLICE))?;
        let mut fds = [PollFd::from_borrowed_fd(stream.as_fd(), PollFlags::IN)];
        match poll(&mut fds, Some(&slice)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return Ok(!source.stopped()),
            Err(error) => return Err(std::io::Error::from(error).into()),
        }
    }
}

/// Serves at most one grant read: the first byte within the idle window, the rest of an
/// exact 33-byte grant request within `min(expiry, first byte + 2 s)`, no trailing byte, the
/// live source at receipt and again before the reply is queued. `Ok(false)` is a clean end
/// (stop, expiry or EOF while idle); anything else refuses.
fn serve_one(
    stream: &mut PeerStream,
    grant: &[u8; AUTH_PAYLOAD],
    expiry: Instant,
    source: &GrantSource<'_>,
) -> Result<bool> {
    if !idle(stream, expiry, source)? {
        return Ok(false);
    }
    let mut request = [0; AUTH_REQUEST];
    stream.set_until(Some(expiry));
    if stream.read(&mut request[..1])? == 0 {
        return Ok(false);
    }
    let cutoff = shortened(Some(expiry), Instant::now(), EXCHANGE_LIMIT);
    stream.set_until(Some(cutoff));
    stream.read_exact(&mut request[1..])?;
    ensure!(!pending(stream), "trailing bytes after the grant request");
    let challenge = grant_request(&request).context("not an exact grant read")?;
    source.check(stream, cutoff).context("at receipt")?;
    let reply = auth_reply(VERB_GRANT, challenge, grant);
    source.check(stream, cutoff).context("before queueing")?;
    stream.write_all(&reply)?;
    Ok(true)
}

/// A borrowed pair's responder never escapes the scope that owns its listener custody.
/// Only a fully owned pair can supply the worker of a persistent session.
pub(super) trait ResponderScope<'c> {
    fn start(self, run: impl FnOnce() -> Result<()> + Send + 'c) -> std::io::Result<Responder<'c>>;
}

pub(super) enum Responder<'c> {
    Scoped(ScopedJoinHandle<'c, Result<()>>),
    Owned(thread::JoinHandle<Result<()>>),
}

impl Responder<'_> {
    fn join(self) -> thread::Result<Result<()>> {
        match self {
            Self::Scoped(handle) => handle.join(),
            Self::Owned(handle) => handle.join(),
        }
    }
}

impl<'c> ResponderScope<'c> for &'c thread::Scope<'c, '_> {
    fn start(self, run: impl FnOnce() -> Result<()> + Send + 'c) -> std::io::Result<Responder<'c>> {
        thread::Builder::new()
            .name("arx-actor-authority".into())
            .spawn_scoped(self, run)
            .map(Responder::Scoped)
    }
}

pub(super) struct OwnedResponder;
impl ResponderScope<'static> for OwnedResponder {
    fn start(
        self,
        run: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> std::io::Result<Responder<'static>> {
        thread::Builder::new()
            .name("arx-actor-authority".into())
            .spawn(run)
            .map(Responder::Owned)
    }
}

/// Serves `ARXAUTH1` grant reads on the dedicated authority channel. Armed before the
/// control lane's `Enrolled` and gated on it; bounded by the provisional expiry. Child
/// bindings (verb 2) stay closed: any other request closes the channel and the actor
/// refuses. Any failure latches and shuts the channel down, and is returned by
/// [`Self::close`].
pub(super) struct AuthorityLane<'c> {
    endpoint: PeerStream,
    gate: Arc<AtomicBool>,
    latch: Latch,
    worker: Option<Responder<'c>>,
}

impl<'c> AuthorityLane<'c> {
    fn start(
        scope: impl ResponderScope<'c>,
        mut stream: PeerStream,
        grant: [u8; AUTH_PAYLOAD],
        expiry: Instant,
        source: GrantSource<'c>,
    ) -> Result<Self> {
        let endpoint = stream.try_clone()?;
        let gate = Arc::new(AtomicBool::new(false));
        let latch = source.latch.clone();
        let open = Arc::clone(&gate);
        let worker = scope.start(move || {
            let served = (|| -> Result<()> {
                while !open.load(Ordering::SeqCst) {
                    if source.stopped() || Instant::now() >= expiry {
                        return Ok(());
                    }
                    std::thread::sleep(GATE_SLICE);
                }
                while serve_one(&mut stream, &grant, expiry, &source)? {}
                Ok(())
            })();
            source.latch.trip();
            stream.shutdown();
            served
        })?;
        Ok(Self {
            endpoint,
            gate,
            latch,
            worker: Some(worker),
        })
    }

    /// Opens the gate after the control lane's `Enrolled` was written.
    fn open(&self) {
        self.gate.store(true, Ordering::SeqCst);
    }

    /// The responder still serves: its failure latch is clear (any end of the worker, clean
    /// or refused, trips it) and its channel has neither hung up nor failed.
    fn live(&self) -> bool {
        !self.latch.tripped() && socket_live(self.endpoint.as_fd())
    }

    /// The channel's retained original peer pidfd.
    fn peer(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.endpoint.peer_pidfd()
    }

    pub(super) fn shutdown(&self) {
        self.latch.trip();
        self.endpoint.shutdown();
    }

    /// Stops and joins the responder and returns its outcome: a refused request, a
    /// withdrawn pair or a panic is an error.
    pub(super) fn close(mut self) -> Result<()> {
        self.shutdown();
        match self.worker.take().map(Responder::join) {
            None => Ok(()),
            Some(Ok(served)) => served.context("grant responder"),
            Some(Err(_)) => bail!("grant responder panicked"),
        }
    }
}

impl Drop for AuthorityLane<'_> {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("arxd: grant responder refused: {error:#}"),
                Err(_) => eprintln!("arxd: grant responder panicked"),
            }
        }
    }
}

/// The actor's view of `Enrolled`: grant epoch, installation and principal.
pub(crate) fn decode_enrolled(body: &[u8]) -> Result<(u64, [u8; 16], String)> {
    ensure!(
        body.len() > 24 && body.len() <= 24 + PRINCIPAL_MAX,
        "Enrolled body"
    );
    let epoch = u64::from_le_bytes(body[..8].try_into()?);
    let installation: [u8; 16] = body[8..24].try_into()?;
    let principal = std::str::from_utf8(&body[24..])?.to_owned();
    if epoch == 0 || installation == [0; 16] {
        bail!("Enrolled body identities");
    }
    Ok((epoch, installation, principal))
}

mod phase_two;
pub(crate) use phase_two::{Joined, Witnessed};
#[cfg(test)]
#[path = "tests/authority.rs"]
mod tests;

#[cfg(test)]
pub(super) use tests::join_for_publication;
