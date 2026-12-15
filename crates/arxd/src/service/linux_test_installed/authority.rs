//! Live service–actor authority (F-3 §2, alignment §4.5; ADR 0101 (c), A and P2, D2-2 C3):
//! the service end of the authenticated private actor route.
//!
//! The service binds `service/actor.sock` (enrolled-UID ACL) and accepts only the lanes of
//! one registered M1 pair. Every accepted lane is authenticated by the pair **before any
//! protocol byte**: `SO_PASSCRED` is armed, the peer's `SO_PEERCRED` and original
//! `SO_PEERPIDFD` are the registered birth child as the owner, the manager confirms both
//! original handles of the registered `arxd.service` invocation, and the pair's census holds.
//! No PID is reopened and no cross-UID procfs is read. Every later span on every lane must
//! carry exactly the original child's credentials.
//!
//! The session binding carries the registered **launch ID** (never the manager invocation),
//! so a `Hello` from anything else fails `Session::accept` and nothing is minted. The
//! provisional P2 publication then writes `owner-enrollment.v1` (0440, 364 bytes) only while
//! the live deployment still names the original nonzero P1 writer epoch, the pair is valid,
//! the open is not cancelled and the provisional window holds, and re-checks the same before
//! the request lane's `Enrolled` and after the authority and control lanes, before the
//! control lane's `Enrolled`. The grant-only `ARXAUTH1` responder is armed before that last
//! `Enrolled` and serves only after it was written.
//!
//! The C3 session never joins `issuer-ready`: [`ProvisionalSession::join_issuer_ready`]
//! always refuses and retires the pair, so neither side reaches dispatch, the actor slot,
//! guest or control workers, the grants registry, the heartbeat or the journal. Every
//! kernel, manager and ACL path is **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    actor::{EnrollmentRecord, PREAMBLE, RecordInvocation, binding_from_preamble},
    clock::PairedClock,
    filesystem::{ListenerCustody, PublishedEnrollment},
    peer::{
        AUTH_PAYLOAD, AUTH_REQUEST, EXCHANGE_LIMIT, Latch, VERB_GRANT, auth_reply, grant_request,
        join_issuer_ready,
        registered::{PairAuthority, PairFacts, accept_lane, budget},
        shortened,
        wire::PeerStream,
    },
    protocol::{Frame, Role, Session, Verb, read_frame, write_frame},
    session::{ActorSession, Lane},
};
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
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub(crate) const IO_DEADLINE: Duration = Duration::from_secs(5);
/// How long the service waits for the registered actor's first connection.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(30);
/// The provisional P2 window: publication through the control `Enrolled`, and the longest
/// the gated grant responder idles.
pub(crate) const PROVISIONAL: Duration = Duration::from_secs(10);
const PRINCIPAL_MAX: usize = 256;
const GATE_SLICE: Duration = Duration::from_millis(1);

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
    custody: ListenerCustody,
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
            custody,
            cfg,
            clock,
        })
    }

    pub(crate) fn retire(&mut self) -> Result<()> {
        drop(self.listener.take());
        self.custody.retire_leaf()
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
        pair: &mut dyn PairAuthority,
        until: Instant,
        stop: &AtomicBool,
    ) -> Result<PeerStream> {
        let stream = self.next_connection(until, stop)?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(IO_DEADLINE))?;
        stream.set_write_timeout(Some(IO_DEADLINE))?;
        accept_lane(pair, stream, until)
    }

    /// Writes a fresh preamble and accepts exactly the registered launch ID's `Hello`.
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
        Ok((session, hello))
    }

    /// The publication preconditions, re-checked at every P2 point: not cancelled, inside
    /// the provisional window, the live deployment still the original P1 writer epoch and
    /// policy, and the pair (manager and census) still valid.
    fn still_valid(
        &self,
        pair: &mut dyn PairAuthority,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
        until: Instant,
    ) -> Result<()> {
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        ensure!(Instant::now() < until, "provisional window expired");
        ensure!(
            deployment()?
                == (
                    self.cfg.writer_epoch,
                    self.cfg.policy_generation,
                    self.cfg.workload_policy
                ),
            "the P1 writer epoch or deployment changed"
        );
        pair.revalidate(budget(until)?)?;
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        ensure!(Instant::now() < until, "provisional window expired");
        Ok(())
    }

    /// Authenticates the registered pair's lanes and publishes the provisional P2 session.
    /// Any refusal retires the pair (its subtree is killed and drained). A refusal before
    /// the record leaves no record and mints nothing.
    ///
    /// # Errors
    ///
    /// Any failed check, cancellation or deadline.
    pub(crate) fn accept_registered(
        &self,
        mut pair: Box<dyn PairAuthority>,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
    ) -> Result<ProvisionalSession> {
        match self.provisional(&mut *pair, deployment, stop) {
            Ok(mut session) => {
                session.pair = Some(pair);
                Ok(session)
            }
            Err(error) => {
                let _ = pair.retire();
                Err(error)
            }
        }
    }

    fn provisional(
        &self,
        pair: &mut dyn PairAuthority,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
    ) -> Result<ProvisionalSession> {
        let facts = pair.facts();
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
        let (mut session, hello) = self.greet(&mut stream, facts.launch_id)?;
        let record = pair_record(&self.cfg, &facts)?;
        let encoded = record.encode()?;
        self.still_valid(pair, deployment, stop, until)?;
        let enrollment = self.custody.publish(&encoded)?;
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
        write_frame(&mut stream, &enrolled)?;
        let lanes = until.min(Instant::now() + IO_DEADLINE);
        let authority = self.accept_lane(pair, lanes, stop)?;
        let mut control = self.accept_lane(pair, lanes, stop)?;
        let (mut lane, hello) = self.greet(&mut control, facts.launch_id)?;
        let again = lane.next(Verb::Enrolled, hello.scope, hello.deadline_mono_ms, body)?;
        self.custody.verify_enrollment(&enrollment)?;
        self.still_valid(pair, deployment, stop, until)?;
        let responder = AuthorityLane::start(authority, grant_payload(&record), until)?;
        write_frame(&mut control, &again)?;
        responder.open();
        stream.set_until(None);
        control.set_until(None);
        Ok(ProvisionalSession {
            request: Lane::new(stream, session),
            control: Lane::new(control, lane),
            authority: Some(responder),
            _enrollment: enrollment,
            pair: None,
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
/// record and the gated grant responder. It never becomes a joined session in C3.
pub(crate) struct ProvisionalSession {
    request: Lane,
    control: Lane,
    authority: Option<AuthorityLane>,
    _enrollment: PublishedEnrollment,
    pair: Option<Box<dyn PairAuthority>>,
}

impl ProvisionalSession {
    /// The `issuer-ready` join. C5 owns records 10–11 and PR D owns `attest_accepted`, so
    /// in C3 this always refuses and retires the session: the lanes and responder close and
    /// the pair is retired (its subtree killed, drained and reaped).
    ///
    /// # Errors
    ///
    /// Always.
    pub(crate) fn join_issuer_ready(mut self) -> Result<ActorSession> {
        let refused = match join_issuer_ready() {
            Err(error) => error,
            Ok(()) => anyhow!("issuer-ready join is closed until D2-2 C5"),
        };
        self.retire();
        Err(refused)
    }

    fn retire(&mut self) {
        if let Some(authority) = self.authority.take() {
            authority.shutdown();
        }
        self.request.shutdown();
        self.control.shutdown();
        if let Some(mut pair) = self.pair.take() {
            let _ = pair.retire();
        }
    }
}

impl Drop for ProvisionalSession {
    fn drop(&mut self) {
        self.retire();
    }
}

/// The `ARXAUTH1` grant payload: epochs, invocations, owner tags, policy generation and the
/// workload policy, exactly as recorded.
fn grant_payload(r: &EnrollmentRecord) -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    let ids = [
        r.enrollment,
        r.issuer_epoch,
        r.writer_epoch,
        r.service.id,
        r.actor.id,
        r.peer,
        r.session,
    ];
    for (i, id) in ids.iter().enumerate() {
        p[i * 16..i * 16 + 16].copy_from_slice(id);
    }
    p[112..120].copy_from_slice(&r.policy_generation.to_le_bytes());
    p[120..].copy_from_slice(&r.workload_policy);
    p
}

/// Unread bytes (or a hangup) are waiting on `stream`.
fn pending(stream: &PeerStream) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(stream.as_fd(), PollFlags::IN)];
    !matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
}

/// Serves exactly one grant read: the first byte within the idle window, the rest of an
/// exact 33-byte grant request within `min(expiry, first byte + 2 s)`, no trailing byte,
/// and the reply only while the latch is clear and the cutoff holds.
fn serve_one(
    stream: &mut PeerStream,
    grant: &[u8; AUTH_PAYLOAD],
    expiry: Instant,
    latch: &Latch,
) -> bool {
    let mut request = [0; AUTH_REQUEST];
    stream.set_until(Some(expiry));
    if !matches!(stream.read(&mut request[..1]), Ok(1)) {
        return false;
    }
    let cutoff = shortened(Some(expiry), Instant::now(), EXCHANGE_LIMIT);
    stream.set_until(Some(cutoff));
    if stream.read_exact(&mut request[1..]).is_err() || pending(stream) {
        return false;
    }
    let Some(challenge) = grant_request(&request) else {
        return false;
    };
    if latch.tripped() || Instant::now() >= cutoff {
        return false;
    }
    stream
        .write_all(&auth_reply(VERB_GRANT, challenge, grant))
        .is_ok()
}

/// Serves `ARXAUTH1` grant reads on the dedicated authority channel. Armed before the
/// control lane's `Enrolled` and gated on it; bounded by the provisional expiry. Child
/// bindings (verb 2) stay closed: any other request closes the channel and the actor
/// refuses. Any failure latches and shuts the channel down.
pub(super) struct AuthorityLane {
    endpoint: PeerStream,
    gate: Arc<AtomicBool>,
    latch: Latch,
    worker: Option<JoinHandle<()>>,
}

impl AuthorityLane {
    fn start(mut stream: PeerStream, grant: [u8; AUTH_PAYLOAD], expiry: Instant) -> Result<Self> {
        let endpoint = stream.try_clone()?;
        let gate = Arc::new(AtomicBool::new(false));
        let latch = Latch::default();
        let (open, closed) = (Arc::clone(&gate), latch.clone());
        let worker = std::thread::Builder::new()
            .name("arx-actor-authority".into())
            .spawn(move || {
                while !open.load(Ordering::SeqCst) {
                    if closed.tripped() || Instant::now() >= expiry {
                        closed.trip();
                        stream.shutdown();
                        return;
                    }
                    std::thread::sleep(GATE_SLICE);
                }
                while !closed.tripped() && serve_one(&mut stream, &grant, expiry, &closed) {}
                closed.trip();
                stream.shutdown();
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

    pub(super) fn shutdown(&self) {
        self.latch.trip();
        self.endpoint.shutdown();
    }
}

impl Drop for AuthorityLane {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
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

#[cfg(test)]
#[path = "tests/authority.rs"]
mod tests;
