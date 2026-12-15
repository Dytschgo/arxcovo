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
    authority::{AuthorityLane, IO_DEADLINE},
    clock::{PairedClock, PairedSample},
    grants::{GrantRegistry, LEASE_MS, RevokeAck, RevokeOutcome},
    peer::wire::PeerStream,
    protocol::{Frame, Scope, Session, Verb, read_frame, write_frame},
};
use crate::vm::linux_installed::{ActorRpc, JournalServer, recv_frame};
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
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

/// The service end of one enrolled actor session.
pub(crate) struct ActorSession {
    request_lane: Mutex<Lane>,
    control_lane: Mutex<Lane>,
    pidfd: OwnedFd,
    failed: AtomicBool,
    clock: Arc<PairedClock>,
    epoch: u64,
    invocation: [u8; 16],
    actor_pid: u32,
    pub(super) authority: Option<AuthorityLane<'static>>,
}

impl ActorSession {
    /// Assembles the session from the request and control lanes of one enrolled process:
    /// `(grant epoch, registered launch ID, actor pid)` and its pidfd.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "D2-2 C5 assembles the joined session after issuer-ready"
        )
    )]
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
        }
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
        let mut lane = lock(&self.request_lane);
        let Lane { stream, session } = &mut *lane;
        // One fresh absolute deadline, installed before the write and kept through the
        // reply; never one left over from an earlier call.
        stream.set_until(Some(Instant::now() + timeout));
        let deadline = self.deadline(timeout)?;
        write_frame(stream, &session.next(verb, scope, deadline, body)?)?;
        loop {
            let (frame, fds) = recv_frame(stream)?;
            let sample = self.clock.sample()?;
            session.accept(&frame, sample.release().monotonic_ms)?;
            if frame.verb != Verb::Journal {
                ensure!(fds.is_empty(), "actor reply carried descriptors");
                return Ok(frame);
            }
            // ADR 0101 A.5: a nested journal request repeats this request's scope (its own
            // expected revision aside) and never outlives this request's deadline.
            let bound = Scope {
                expected_revision: scope.expected_revision,
                ..frame.scope
            } == scope;
            ensure!(
                bound && frame.deadline_mono_ms <= deadline,
                "nested journal outside its request"
            );
            let cutoff = journal_cutoff(sample, frame.deadline_mono_ms)?;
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
    ) -> Result<()> {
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

    pub(super) fn close(&self) {
        self.failed.store(true, Ordering::SeqCst);
        if let Some(authority) = &self.authority {
            authority.shutdown();
        }
        for lane in [&self.request_lane, &self.control_lane] {
            lock(lane).stream.shutdown();
        }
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

impl ActorRpc for ActorSession {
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
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        let mut fds = [PollFd::from_borrowed_fd(self.pidfd.as_fd(), PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default())).is_ok_and(|n| n == 0)
    }
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod tests;
