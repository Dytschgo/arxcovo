//! The supervisor's Phase 2 (`issuer-ready`, records 10–11, D2-2 C5) over a provisional
//! session, and the closed join seam for PR D. **Unverified on real hardware.**
//!
//! [`ActorRoute::issuer_ready`] takes the pair's retained registration channel once, binds
//! record 10 to the published record, the control-lane `Enrolled` epoch, the registration
//! transcript and generation and the P1 writer epoch under a fresh cutoff capped by the
//! provisional window, and verifies record 11. Each recheck re-verifies the published
//! record's pinned inode, ACL and bytes, the live deployment's P1 writer epoch and policy,
//! cancellation, the window and the pair (manager and census). Any failure retires the whole
//! provisional session and reports a failed cleanup with the refusal.
//!
//! [`ProvisionalSession::join_readiness`] is the non-circular seam: it consumes the proof,
//! rechecks the watched channel, the live pair and the cutoff, and then needs PR D's B2
//! service witness, so in C5 it always refuses and retires.
#![forbid(unsafe_code)]

use super::{ActorRoute, DeploymentNow, ProvisionalSession, with_pair};
use crate::service::{
    launch::issuer_ready::{
        self, Channel, Credentials, IssuerReadyProof, JOIN_CLOSED, RoleId, Session,
        SupervisorPhase, SupervisorSide, birth_id, with_cleanup,
    },
    linux_test_installed::{peer::registered::PhaseTwo, session::ActorSession},
};
use anyhow::{Context, Result, anyhow};
use arxcovo_b1::protocol::Nonce;
use std::{sync::atomic::AtomicBool, time::Instant};

/// The provisional session's services to Phase 2.
struct Bridge<'a> {
    route: &'a ActorRoute,
    session: &'a mut ProvisionalSession,
    deployment: &'a dyn Fn() -> Result<DeploymentNow>,
    stop: &'a AtomicBool,
}

impl SupervisorSide for Bridge<'_> {
    fn channel(&mut self) -> Result<&mut dyn Channel> {
        let channel = self
            .session
            .registration
            .as_mut()
            .context("registration channel retired")?;
        Ok(&mut **channel)
    }

    fn nonce(&mut self) -> Result<Nonce> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("random: {e}"))?;
        Ok(nonce)
    }

    fn recheck(&mut self) -> Result<()> {
        self.route
            .custody
            .verify_enrollment(&self.session.enrollment)?;
        let pair = self
            .session
            .pair
            .as_ref()
            .context("registered pair retired")?;
        self.route
            .still_valid(pair, self.deployment, self.stop, self.session.until)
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
        session: &mut ProvisionalSession,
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
        session.phase = Some(phase);
        if proof.is_ok() {
            session.ready = Some(bound);
        }
        proof
    }
}

/// Takes the one-shot phase and the registration channel and assembles the bound session.
fn prepare(s: &mut ProvisionalSession) -> Result<(SupervisorPhase, Session, Credentials, u64)> {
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

impl ProvisionalSession {
    /// The join seam for PR D: `ready` must be this session's own proof, the watched
    /// registration channel quiet with the actor's original pidfd live, the pair valid and
    /// the cutoff unexpired; then PR D's B2 service witness, ledger and qualifier must join.
    /// C5 has no witness, so this always refuses and retires the session.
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

    fn join_checks(&mut self, ready: IssuerReadyProof) -> Result<()> {
        let bound = self.ready.context("issuer-ready did not complete")?;
        let channel = self
            .registration
            .as_mut()
            .context("registration channel retired")?;
        channel.peer_live()?;
        channel.quiet().context("record after 11")?;
        let now = channel.now_ms()?;
        let until = self.until;
        with_pair(
            self.pair.as_ref().context("registered pair retired")?,
            until,
            |pair| pair.revalidate(until),
        )?;
        issuer_ready::join_readiness(ready, &bound, now)
    }
}
