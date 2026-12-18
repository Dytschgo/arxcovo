//! The service end of one enrolled actor session (alignment §4.5): a request lane for guest,
//! qualifier and nested journal traffic, and a separate control lane for grant issue and
//! heartbeat renewal, `Revoke(epoch)` and guest-link polls. Each lane has its own mutex, stream,
//! session challenge and sequence space, so a `Revoke` or a renewal never waits behind an
//! in-flight Start or Stop (which holds only the request lane, for at most its own budget plus
//! slack), and no lock is shared between the lanes. Descriptors are accepted only on nested
//! `Journal` frames of the request lane and are handed to the journal server, which decides
//! whether that exact call may carry them; descriptors on any reply refuse.
#![forbid(unsafe_code)]

use super::{
    actor::ENROLLMENT_LEN,
    authority::{AuthorityLane, IO_DEADLINE, SharedPair, decode_enrolled, retire_pair},
    clock::{PairedClock, PairedSample},
    grants::{GrantRegistry, LEASE_MS, RevokeAck, RevokeOutcome},
    peer::{AUTH_PAYLOAD, registered::PairFacts, wire::PeerStream},
    protocol::{Frame, Scope, Session, Verb, read_frame, write_frame},
};
use crate::{
    service::launch::issuer_ready,
    vm::linux_installed::{
        ActorRpc, JournalServer, LiveAuthorization, record_proven_teardown, recv_frame, send_frame,
    },
};
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Heartbeat period: four renewals per lease, so one lost renewal never lapses a live grant.
const HEARTBEAT: Duration = Duration::from_millis(LEASE_MS / 4);

/// One authenticated connection of the enrolled actor: its stream and its own session.
pub(crate) struct Lane {
    stream: PeerStream,
    session: Session,
}

impl Lane {
    pub(crate) fn new(stream: PeerStream, session: Session) -> Self {
        Self { stream, session }
    }

    pub(crate) fn shutdown(&self) {
        self.stream.shutdown();
    }

    /// The lane's stream, for a provisional liveness probe.
    pub(crate) fn stream(&self) -> &PeerStream {
        &self.stream
    }

    /// A duplicate of this lane's socket, for `SO_PEERCRED` only.
    pub(super) fn peer_fd(&self) -> Result<OwnedFd> {
        Ok(self.stream.as_fd().try_clone_to_owned()?)
    }
}

fn lock(lane: &Mutex<Lane>) -> MutexGuard<'_, Lane> {
    lane.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Charge time spent validating the frame to the original paired sample. The wire clock
/// rounds down to milliseconds, so discard its partial first millisecond as well.
fn journal_cutoff(sample: PairedSample, deadline_ms: u64) -> Result<Instant> {
    let remaining = deadline_ms.saturating_sub(sample.release().monotonic_ms);
    let cutoff = sample
        .vm()
        .monotonic
        .checked_add(Duration::from_millis(remaining.saturating_sub(1)))
        .context("journal deadline overflow")?;
    ensure!(Instant::now() < cutoff, "journal cutoff elapsed");
    Ok(cutoff)
}

/// The published P2 facts of one joined session, which the B2 service witness re-verifies
/// independently at P3 (ADR 0100 Decision 3, ADR 0101 "P2 retains the published enrollment
/// pin, bytes and independent registration").
pub(super) struct Published {
    /// A duplicate of the request-lane socket, for `SO_PEERCRED` without the lane lock.
    pub(super) peer: OwnedFd,
    /// The installed root directory the route holds (`/run/arxcovo/installed`).
    pub(super) root: OwnedFd,
    /// The published record's pinned inode.
    pub(super) pin: OwnedFd,
    pub(super) record: [u8; ENROLLMENT_LEN],
    /// The control and request lanes' `Enrolled` body as written.
    pub(super) enrolled: Vec<u8>,
    /// The route's stage installation and enrolled principal.
    pub(super) stage: ([u8; 16], String),
    /// The independently enrolled owner `(uid, gid)`.
    pub(super) owner: (u32, u32),
    /// The registered pair's authenticated registration evidence.
    pub(super) registered: PairFacts,
    /// The `ARXAUTH1` grant payload the responder served.
    pub(super) grant: [u8; AUTH_PAYLOAD],
    /// The provisional session and generation record 11 bound.
    pub(super) readiness: issuer_ready::Session,
}

/// The service end of one enrolled actor session.
pub(crate) struct ActorSession<'c> {
    request_lane: Mutex<Lane>,
    control_lane: Mutex<Lane>,
    pidfd: OwnedFd,
    failed: AtomicBool,
    clock: Arc<PairedClock>,
    epoch: u64,
    invocation: [u8; 16],
    actor_pid: u32,
    pub(super) authority: Option<AuthorityLane<'c>>,
    pub(super) published: Option<Box<Published>>,
    /// The registered pair (and its retained registration channel) a join hands over: the
    /// actor subtree lives exactly as long as this session, and closing or dropping the
    /// session retires it.
    pair: OnceLock<Retirement<'c>>,
    generation: OnceLock<Arc<dyn LiveAuthorization>>,
}

struct Retirement<'c> {
    peer: Option<([u8; 16], u64)>,
    adopted: Mutex<Option<Adopted<'c>>>,
    outcome: OnceLock<Result<(), String>>,
}

type Adopted<'c> = (
    SharedPair<'c>,
    Option<Box<dyn issuer_ready::Channel + Send>>,
);

impl<'c> ActorSession<'c> {
    /// Assembles the session from the request and control lanes of one enrolled process:
    /// `(grant epoch, registered launch ID, actor pid)` and its pidfd.
    pub(super) fn assemble(
        request: Lane,
        control: Lane,
        pidfd: OwnedFd,
        clock: Arc<PairedClock>,
        (epoch, invocation, actor_pid): (u64, [u8; 16], u32),
    ) -> Self {
        Self {
            request_lane: Mutex::new(request),
            control_lane: Mutex::new(control),
            pidfd,
            failed: AtomicBool::new(false),
            clock,
            epoch,
            invocation,
            actor_pid,
            authority: None,
            published: None,
            pair: OnceLock::new(),
            generation: OnceLock::new(),
        }
    }

    /// The join hands the registered pair and its registration channel to this session.
    pub(super) fn adopt(
        &self,
        pair: SharedPair<'c>,
        registration: Option<Box<dyn issuer_ready::Channel + Send>>,
    ) {
        let retirement = Retirement {
            peer: self.peer(),
            adopted: Mutex::new(Some((pair, registration))),
            outcome: OnceLock::new(),
        };
        assert!(self.pair.set(retirement).is_ok(), "pair already adopted");
    }

    // The generation watch must never join itself. Observe its shared closing
    // latch and the original pidfd independently of RPCs and the pair lock.
    pub(super) fn supervise(self: &Arc<Self>, generation: Arc<dyn LiveAuthorization>) -> Result<()>
    where
        'c: 'static,
    {
        ensure!(
            self.pair.get().is_some() && self.generation.set(generation).is_ok(),
            "invalid actor supervision"
        );
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("arx-actor-retirement".into())
            .spawn(move || {
                while let Some(session) = weak.upgrade() {
                    if session.lost() {
                        session.close();
                        break;
                    }
                    drop(session);
                    std::thread::sleep(Duration::from_millis(50));
                }
            })?;
        Ok(())
    }

    // Claim exactly once, release the adoption mutex before joining the
    // generation watch, and give every closer the same terminal result.
    pub(super) fn retire_pair(&self) -> Result<()> {
        let Some(state) = self.pair.get() else {
            return Ok(());
        };
        let result = state.outcome.get_or_init(|| {
            let adopted = state
                .adopted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let (pair, _registration) =
                adopted.ok_or_else(|| "actor pair already consumed".to_owned())?;
            retire_pair(&pair).map_err(|error| format!("{error:#}"))?;
            if let Some((registration, generation)) = state.peer {
                record_proven_teardown(registration, generation);
            }
            Ok(())
        });
        result.clone().map_err(anyhow::Error::msg)
    }

    /// Inspection during the unpublished join, before either lane can carry an RPC.
    pub(super) fn lanes(&self) -> (MutexGuard<'_, Lane>, MutexGuard<'_, Lane>) {
        (lock(&self.request_lane), lock(&self.control_lane))
    }

    fn published(&self) -> Result<&Published> {
        self.published
            .as_deref()
            .context("session has no published enrollment")
    }

    /// The bound provisional session and generation this session joined.
    pub(super) fn readiness(&self) -> Result<issuer_ready::Session> {
        Ok(self.published()?.readiness)
    }

    /// A duplicate of the request-lane socket made at assembly (`SO_PEERCRED` only).
    pub(crate) fn peer_fd(&self) -> Result<BorrowedFd<'_>> {
        Ok(self.published()?.peer.as_fd())
    }

    /// The original accept-time pidfd of the registered birth child.
    pub(crate) fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// The installed root directory the route opened.
    pub(crate) fn installed_root(&self) -> Result<BorrowedFd<'_>> {
        Ok(self.published()?.root.as_fd())
    }

    /// The published record's pinned inode.
    pub(crate) fn enrollment_pin(&self) -> Result<BorrowedFd<'_>> {
        Ok(self.published()?.pin.as_fd())
    }

    /// The exact bytes `publish` wrote.
    pub(crate) fn enrollment_record(&self) -> Result<&[u8; ENROLLMENT_LEN]> {
        Ok(&self.published()?.record)
    }

    /// The installation and principal sent in `Enrolled`.
    pub(crate) fn enrolled(&self) -> Result<([u8; 16], String)> {
        let (_, installation, principal) = decode_enrolled(&self.published()?.enrolled)?;
        Ok((installation, principal))
    }

    /// The route's stage installation and enrolled principal.
    pub(crate) fn stage(&self) -> Result<([u8; 16], &str)> {
        let (installation, principal) = &self.published()?.stage;
        Ok((*installation, principal.as_str()))
    }

    /// The independently enrolled owner `(uid, gid)`.
    pub(crate) fn owner(&self) -> Result<(u32, u32)> {
        Ok(self.published()?.owner)
    }

    /// The registered pair's authenticated registration evidence.
    pub(crate) fn registered(&self) -> Result<PairFacts> {
        Ok(self.published()?.registered)
    }

    /// The `ARXAUTH1` grant payload the responder served.
    pub(crate) fn grant(&self) -> Result<&[u8; AUTH_PAYLOAD]> {
        Ok(&self.published()?.grant)
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn invocation(&self) -> [u8; 16] {
        self.invocation
    }

    /// The original actor's pid as observed in the kernel at enrollment.
    pub(crate) fn actor_pid(&self) -> u32 {
        self.actor_pid
    }

    fn now(&self) -> Result<u64> {
        Ok(self.clock.sample()?.release().monotonic_ms)
    }

    fn deadline(&self, timeout: Duration) -> Result<u64> {
        self.now()?
            .checked_add(u64::try_from(timeout.as_millis())?)
            .context("deadline")
    }

    fn exchange(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<Frame> {
        ensure!(self.alive(), "actor session lost");
        let start = self.clock.sample()?;
        let mut until = start
            .vm()
            .monotonic
            .checked_add(timeout)
            .context("request timeout")?;
        if let Some(cap) = journal.and_then(JournalServer::run_cutoff) {
            until = until.min(cap);
        }
        let remaining = until.saturating_duration_since(start.vm().monotonic);
        let deadline = start
            .release()
            .monotonic_ms
            .checked_add(u64::try_from(remaining.as_millis())?)
            .context("request deadline")?;
        let mut lane = loop {
            ensure!(Instant::now() < until, "request lane timeout");
            match self.request_lane.try_lock() {
                Ok(lane) => break lane,
                Err(TryLockError::Poisoned(_)) => anyhow::bail!("request lane poisoned"),
                Err(TryLockError::WouldBlock) => std::thread::sleep(
                    Duration::from_millis(1).min(until.saturating_duration_since(Instant::now())),
                ),
            }
        };
        ensure!(self.alive() && Instant::now() < until, "request expired");
        let Lane { stream, session } = &mut *lane;
        stream.set_until(Some(until));
        let outer = session.next(verb, scope, deadline, body)?;
        write_frame(stream, &outer)?;
        loop {
            let (frame, fds) = recv_frame(stream)?;
            let sample = self.clock.sample()?;
            session.accept(&frame, sample.release().monotonic_ms)?;
            ensure!(Instant::now() < until, "request expired");
            if !matches!(frame.verb, Verb::Journal | Verb::Produce | Verb::Media) {
                ensure!(fds.is_empty(), "actor reply carried descriptors");
                return Ok(frame);
            }
            // Only guest journals can advance their expected revision.
            let guest = matches!(
                verb,
                Verb::GuestStart
                    | Verb::GuestStop
                    | Verb::GuestForce
                    | Verb::GuestRecover
                    | Verb::GuestDispose
                    | Verb::GuestReady
            );
            let bound = frame.scope == scope
                || guest
                    && frame.verb == Verb::Journal
                    && Scope {
                        expected_revision: scope.expected_revision,
                        ..frame.scope
                    } == scope;
            ensure!(
                bound && frame.deadline_mono_ms <= deadline,
                "nested journal outside its request"
            );
            let cutoff = journal_cutoff(sample, frame.deadline_mono_ms)?.min(until);
            if frame.verb == Verb::Journal {
                let answer = journal.map_or_else(Vec::new, |j| {
                    j.serve(&frame.scope, cutoff, &frame.body, fds)
                });
                ensure!(
                    self.now()? < frame.deadline_mono_ms,
                    "journal answer after its cutoff"
                );
                let reply = session.next(
                    Verb::JournalReply,
                    frame.scope,
                    frame.deadline_mono_ms,
                    answer,
                )?;
                write_frame(stream, &reply)?;
                continue;
            }
            ensure!(
                fds.is_empty() && frame.scope == scope,
                "invalid evidence request"
            );
            let verb = if frame.verb == Verb::Produce {
                Verb::ProduceReply
            } else {
                Verb::MediaReply
            };
            // An empty body with no rights is the sole refusal. Never retry a
            // partial send, or release authorization before the rights transfer.
            let mut sent = None;
            let previous = stream.until();
            stream.set_until(Some(previous.map_or(cutoff, |p| p.min(cutoff))));
            let mut deliver = |answer, rights: Vec<OwnedFd>| {
                sent = Some(
                    session
                        .next(verb, frame.scope, frame.deadline_mono_ms, answer)
                        .and_then(|reply| {
                            let borrowed: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
                            send_frame(stream, &reply, &borrowed)
                        }),
                );
            };
            if let Some(server) = journal {
                server.evidence(&outer, &frame, cutoff, &mut deliver);
            }
            if let Some(result) = sent {
                result?;
            } else {
                let refusal = session.next(verb, frame.scope, frame.deadline_mono_ms, vec![])?;
                write_frame(stream, &refusal)?;
            }
            stream.set_until(previous);
        }
    }

    fn control_exchange(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Frame> {
        ensure!(self.alive(), "actor session lost");
        let mut lane = lock(&self.control_lane);
        let Lane { stream, session } = &mut *lane;
        // One fresh absolute deadline, installed before the write and kept through the reply.
        stream.set_until(Some(Instant::now() + timeout));
        write_frame(
            stream,
            &session.next(verb, scope, self.deadline(timeout)?, body)?,
        )?;
        let frame = read_frame(stream)?;
        session.accept(&frame, self.now()?)?;
        Ok(frame)
    }

    /// A transport failure on either lane ends the session for every later call.
    fn failing(&self, outcome: Result<Frame>) -> Result<(Verb, Vec<u8>)> {
        match outcome {
            Ok(frame) => Ok((frame.verb, frame.body)),
            Err(e) => {
                self.failed.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// Pushes one wire grant (issue or renewal) over the control lane.
    pub(crate) fn push_grant(&self, wire: &[u8]) -> Result<()> {
        let (verb, body) =
            self.control(Verb::Grant, Scope::default(), wire.to_vec(), IO_DEADLINE)?;
        ensure!(
            verb == Verb::Status && body == [1],
            "actor refused the grant"
        );
        Ok(())
    }

    /// Heartbeat renewal of one live grant to `min(cap, now + LEASE_MS)`, pushed to the actor.
    pub(crate) fn renew(&self, registry: &GrantRegistry, grant_id: [u8; 16]) -> Result<()> {
        let grant = registry
            .renew(grant_id, self.now()?)
            .context("grant is not renewable")?;
        self.push_grant(&grant.wire())
    }

    /// Renews every live grant each `HEARTBEAT` until the session fails or `stop` is set. An
    /// unrenewed grant lapses within the lease on both sides, with no revoke needed.
    pub(crate) fn spawn_heartbeat(
        self: &Arc<Self>,
        registry: Arc<GrantRegistry>,
        stop: Arc<AtomicBool>,
    ) -> Result<()>
    where
        'c: 'static,
    {
        let session = Arc::clone(self);
        std::thread::Builder::new()
            .name("arx-actor-heartbeat".into())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) && session.alive() {
                    for id in registry.live_ids() {
                        let _ = session.renew(&registry, id);
                    }
                    std::thread::sleep(HEARTBEAT);
                }
            })?;
        Ok(())
    }

    /// Ends the session: every later call refuses, the responder and both lanes shut down
    /// and the adopted pair is retired.
    pub(super) fn close(&self) {
        if let Err(error) = self.close_checked() {
            eprintln!("arxd: joined actor cleanup incomplete: {error:#}");
        }
    }

    pub(super) fn close_checked(&self) -> Result<()> {
        self.failed.store(true, Ordering::SeqCst);
        let retirement = self.retire_pair();
        if let Some(authority) = &self.authority {
            authority.shutdown();
        }
        for lane in [&self.request_lane, &self.control_lane] {
            lock(lane).stream.shutdown();
        }
        retirement
    }

    /// `Revoke(epoch)` over the control lane and accounting of the actor's ACK; no ACK leaves
    /// the charges unconfirmed.
    pub(crate) fn revoke(&self, registry: &GrantRegistry) -> RevokeOutcome {
        registry.close();
        let ack = self
            .control(
                Verb::Revoke,
                Scope::default(),
                self.epoch.to_le_bytes().to_vec(),
                IO_DEADLINE,
            )
            .ok()
            .filter(|(verb, _)| *verb == Verb::RevokeAck)
            .and_then(|(_, body)| RevokeAck::decode(&body))
            .filter(|ack| ack.epoch == self.epoch);
        registry.accept_ack(&ack.unwrap_or(RevokeAck {
            epoch: 0,
            effects: Vec::new(),
        }))
    }
}

impl Drop for ActorSession<'_> {
    fn drop(&mut self) {
        if self.retire_pair().is_err() {
            eprintln!("arxd: joined actor cleanup incomplete");
        }
    }
}

impl ActorRpc for ActorSession<'_> {
    fn call(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        self.failing(self.exchange(verb, scope, body, timeout, journal))
    }

    fn control(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(Verb, Vec<u8>)> {
        self.failing(self.control_exchange(verb, scope, body, timeout))
    }

    fn alive(&self) -> bool {
        if self.failed.load(Ordering::SeqCst)
            || self
                .generation
                .get()
                .is_some_and(|live| live.lost_generation())
        {
            return false;
        }
        let mut fds = [PollFd::from_borrowed_fd(self.pidfd.as_fd(), PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default())).is_ok_and(|n| n == 0)
    }

    fn peer(&self) -> Option<([u8; 16], u64)> {
        Some((
            self.registered().ok()?.launch_id,
            self.readiness().ok()?.generation,
        ))
    }

    fn contain_loss(&self) -> Result<()> {
        ensure!(self.pair.get().is_some(), "no adopted actor pair to retire");
        self.close_checked()
    }
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod tests;
