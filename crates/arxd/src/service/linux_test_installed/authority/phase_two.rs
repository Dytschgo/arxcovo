//! The supervisor's Phase 2 (`issuer-ready`, records 10–11, D2-2 C5) over a provisional
//! session, and the closed join seam for PR D. **Unverified on real hardware.**
//!
//! [`ActorRoute::issuer_ready`] takes the pair's retained registration channel once, binds
//! record 10 to the published record, the control-lane `Enrolled` epoch, the registration
//! transcript and generation and the P1 writer epoch under a fresh cutoff capped by the
//! provisional window, and verifies record 11. Each recheck requires the whole provisional
//! session to be live (the request, authority and control lanes with their retained peers,
//! and the grant responder's failure latch clear) and re-verifies the published record's
//! pinned inode, ACL and bytes, the live deployment's P1 writer epoch and policy,
//! cancellation and the pair (manager and census), the manager's wait bounded by the Phase 2
//! cutoff. Any failure retires the whole provisional session and reports a failed cleanup
//! with the refusal.
//!
//! [`ProvisionalSession::join_readiness`] is the non-circular seam: it consumes the proof and
//! requires the same live provisional session, the watched channel quiet with the actor's
//! original pidfd live, and the pair valid under a manager wait bounded by the proof's
//! cutoff; after that wait the session, peer, quiet channel and a fresh time are sampled
//! again, so a lane lost, a record arriving or the cutoff passing meanwhile is an invalid
//! proof. Only then does it need PR D's B2 service witness, so in C5 it always refuses and
//! retires.
#![forbid(unsafe_code)]

use super::{ActorRoute, DeploymentNow, ProvisionalSession, socket_live, with_pair};
use crate::service::{
    launch::issuer_ready::{
        self, Channel, Credentials, IssuerReadyProof, JOIN_CLOSED, RoleId, Session,
        SupervisorPhase, SupervisorSide, birth_id, with_cleanup,
    },
    linux_test_installed::{peer::registered::PhaseTwo, session::ActorSession},
};
use anyhow::{Context, Result, anyhow, ensure};
use arxcovo_b1::protocol::Nonce;
use std::{
    os::fd::AsFd,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

/// The provisional session's services to Phase 2.
struct Bridge<'a, 'c> {
    route: &'a ActorRoute,
    session: &'a mut ProvisionalSession<'c>,
    deployment: &'a dyn Fn() -> Result<DeploymentNow>,
    stop: &'a AtomicBool,
}

impl SupervisorSide for Bridge<'_, '_> {
    fn channel(&mut self) -> Result<&mut dyn Channel> {
        self.session.channel()
    }

    fn nonce(&mut self) -> Result<Nonce> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("random: {e}"))?;
        Ok(nonce)
    }

    fn recheck(&mut self, cutoff_ms: u64) -> Result<()> {
        let until = self.session.cutoff(cutoff_ms)?;
        self.session.live(until)?;
        self.route
            .custody
            .verify_enrollment(&self.session.enrollment)?;
        let pair = self
            .session
            .pair
            .as_ref()
            .context("registered pair retired")?;
        self.route
            .still_valid(pair, self.deployment, self.stop, until)?;
        self.session.live(until)
    }

    fn retire(&mut self) -> Result<()> {
        self.session.retire()
    }
}

/// `CLOCK_MONOTONIC` milliseconds of the provisional window's end.
fn open_cutoff_ms(now_ms: u64, until: Instant) -> Result<u64> {
    let left = until.saturating_duration_since(Instant::now());
    now_ms
        .checked_add(u64::try_from(left.as_millis())?)
        .context("open cutoff overflow")
}

impl ActorRoute {
    /// Phase 2 over `session`'s registration channel: record 10, then a verified record 11
    /// from the registered actor. Any failure retires the whole provisional session.
    ///
    /// # Errors
    ///
    /// No registration channel, a second run, or any refused check, with any cleanup failure.
    pub(crate) fn issuer_ready(
        &self,
        session: &mut ProvisionalSession<'_>,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
    ) -> Result<IssuerReadyProof> {
        let prepared = prepare(session);
        let (mut phase, bound, actor, open) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Err(with_cleanup(error, session.retire())),
        };
        let proof = phase.run(
            &mut Bridge {
                route: self,
                session: &mut *session,
                deployment,
                stop,
            },
            &bound,
            actor,
            open,
        );
        if proof.is_ok() {
            session.ready = Some(bound);
        }
        proof
    }
}

/// Takes the one-shot phase and the registration channel and assembles the bound session.
fn prepare(s: &mut ProvisionalSession<'_>) -> Result<(SupervisorPhase, Session, Credentials, u64)> {
    // Consume the latch before any fallible preparation. Neither success nor
    // retirement restores it, even if the channel was never handed off.
    let phase = s.phase.take().context("issuer-ready is one-shot")?;
    let pair = s.pair.as_ref().context("registered pair retired")?;
    let (facts, handoff) = with_pair(pair, s.until, |pair| {
        Ok((pair.facts(), pair.issuer_ready_channel()?))
    })?;
    let PhaseTwo {
        mut channel,
        transcript,
        generation,
    } = handoff;
    let open = open_cutoff_ms(channel.now_ms()?, s.until)?;
    s.registration = Some(channel);
    let r = &s.record;
    let role = |id, pid, start| RoleId {
        id,
        birth: birth_id(pid, start),
    };
    let bound = Session {
        transcript,
        service: role(r.service.id, r.service.pid, r.service.start_ticks),
        actor: role(r.actor.id, r.actor.pid, r.actor.start_ticks),
        generation,
        enrollment: r.enrollment,
        issuer_epoch: r.issuer_epoch,
        enrolled_epoch: s.epoch,
        writer_epoch: r.writer_epoch,
    };
    let actor = Credentials {
        pid: facts.child.pid,
        uid: facts.child.uid,
        gid: facts.child.gid,
    };
    Ok((phase, bound, actor, open))
}

impl ProvisionalSession<'_> {
    fn channel(&mut self) -> Result<&mut dyn Channel> {
        let channel = self
            .registration
            .as_mut()
            .context("registration channel retired")?;
        Ok(&mut **channel)
    }

    /// The absolute instant of the Phase 2 `cutoff_ms`, capped by the provisional window:
    /// every manager wait of a recheck or the join ends by it.
    fn cutoff(&mut self, cutoff_ms: u64) -> Result<Instant> {
        let now = self.channel()?.now_ms()?;
        let left = cutoff_ms
            .checked_sub(now)
            .filter(|ms| *ms > 0)
            .context("issuer-ready cutoff")?;
        Ok(self.until.min(Instant::now() + Duration::from_millis(left)))
    }

    /// The whole provisional session is live: the grant responder still serves (its failure
    /// latch clear, its channel open), the request and control lanes have neither hung up
    /// nor failed, and every lane's retained original peer pidfd still names the live birth
    /// child, checked under the pair before `until`.
    fn live(&self, until: Instant) -> Result<()> {
        ensure!(
            socket_live(self.request.stream().as_fd()),
            "request lane lost"
        );
        ensure!(
            socket_live(self.control.stream().as_fd()),
            "control lane lost"
        );
        let authority = self
            .authority
            .as_ref()
            .filter(|authority| authority.live())
            .context("grant responder lost")?;
        let peers = [
            self.request.stream().peer_pidfd(),
            authority.peer(),
            self.control.stream().peer_pidfd(),
        ];
        let pair = self.pair.as_ref().context("registered pair retired")?;
        with_pair(pair, until, |pair| {
            for peer in peers {
                pair.check_pidfd(peer.context("retained lane peer")?)?;
            }
            Ok(())
        })?;
        ensure!(Instant::now() < until, "issuer-ready cutoff");
        Ok(())
    }

    /// The join seam for PR D: `ready` must be this session's own proof, the whole
    /// provisional session live, the watched registration channel quiet with the actor's
    /// original pidfd live, the pair valid and the cutoff unexpired, each sampled again after
    /// the manager's bounded wait; then PR D's B2 service witness, ledger and qualifier must
    /// join. C5 has no witness, so this always refuses and retires the session.
    ///
    /// # Errors
    ///
    /// Always, with any cleanup failure.
    pub(crate) fn join_readiness(mut self, ready: IssuerReadyProof) -> Result<ActorSession> {
        let refused = match self.join_checks(ready) {
            Err(error) => error,
            Ok(()) => anyhow!(JOIN_CLOSED),
        };
        Err(with_cleanup(refused, self.retire()))
    }

    /// Every check of a valid proof; `Ok` means only the B2 witness is missing.
    fn join_checks(&mut self, ready: IssuerReadyProof) -> Result<()> {
        let bound = self.ready.context("issuer-ready did not complete")?;
        let until = self.cutoff(ready.bound().cutoff_ms)?;
        self.watched()?;
        self.live(until)?;
        with_pair(
            self.pair.as_ref().context("registered pair retired")?,
            until,
            |pair| pair.revalidate(until),
        )?;
        // The manager wait is over: a lane, peer or record that changed during it, or the
        // cutoff passing, is an invalid proof, never the closed join.
        self.live(until)?;
        let now = self.watched()?;
        issuer_ready::join_readiness(ready, &bound, now)
    }

    /// The registration channel's peer is still the original live actor and nothing is
    /// waiting on it; returns a fresh `CLOCK_MONOTONIC` sample taken after both.
    fn watched(&mut self) -> Result<u64> {
        let channel = self.channel()?;
        channel.peer_live()?;
        channel.quiet().context("record after 11")?;
        channel.now_ms()
    }
}
