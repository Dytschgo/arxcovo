//! The supervisor's Phase 2 (`issuer-ready`, records 10–11, D2-2 C5) over a provisional
//! session, and the dual-proof join (D2-2 PR D). **Unverified on real hardware.**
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
//! [`ActorRoute::join`] is the non-circular join: it checks the proof against this
//! provisional session, assembles the joined session (lanes, responder, the original actor
//! pidfd and the published P2 facts) without publishing it, runs the caller's P3 — the B2
//! service witness `attest_accepted` and the ledger and qualifier built from it — over that
//! session, requires the witness to name the same provisional session and generation, then
//! rechecks the pinned record, the live deployment and pair, the quiet channel and the
//! cutoff and spends the proof. Only then does the pair move into the joined session. Any
//! failure closes the assembled session and retires all provisional state; nothing has
//! been published to a slot, grant registry, route, heartbeat or dispatch by then.
#![forbid(unsafe_code)]

use super::{ActorRoute, DeploymentNow, ProvisionalSession, socket_live, with_pair};
use crate::service::{
    launch::issuer_ready::{
        self, Channel, Credentials, IssuerReadyProof, RoleId, Session, SupervisorPhase,
        SupervisorSide, birth_id, with_cleanup,
    },
    linux_test_installed::{
        peer::registered::PhaseTwo,
        session::{ActorSession, Lane, Published},
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use arxcovo_b1::protocol::Nonce;
use std::{
    os::fd::AsFd,
    sync::{Arc, atomic::AtomicBool},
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
        super::lock_until(&self.route.custody, until)?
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
            session.ready = Some((bound, Instant::now()));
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
            .context(issuer_ready::READY_CUTOFF)?;
        Ok(self.until.min(Instant::now() + Duration::from_millis(left)))
    }

    /// The whole provisional session is live: the grant responder still serves (its failure
    /// latch clear, its channel open), the request and control lanes have neither hung up
    /// nor failed, and every lane's retained original peer pidfd still names the live birth
    /// child, checked under the pair before `until`.
    fn live(&self, until: Instant) -> Result<()> {
        self.check_lanes(
            until,
            self.request.as_ref().context("request lane retired")?,
            self.control.as_ref().context("control lane retired")?,
        )
    }

    fn check_lanes(&self, until: Instant, request: &Lane, control: &Lane) -> Result<()> {
        ensure!(socket_live(request.stream().as_fd()), "request lane lost");
        ensure!(socket_live(control.stream().as_fd()), "control lane lost");
        let authority = self
            .authority
            .as_ref()
            .filter(|authority| authority.live())
            .context("grant responder lost")?;
        let peers = [
            request.stream().peer_pidfd(),
            authority.peer(),
            control.stream().peer_pidfd(),
        ];
        let pair = self.pair.as_ref().context("registered pair retired")?;
        with_pair(pair, until, |pair| {
            for peer in peers {
                pair.check_pidfd(peer.context("retained lane peer")?)?;
            }
            Ok(())
        })?;
        ensure!(Instant::now() < until, issuer_ready::READY_CUTOFF);
        Ok(())
    }

    fn watched(&mut self) -> Result<u64> {
        let channel = self.channel()?;
        channel.peer_live()?;
        channel.quiet().context("record after 11")?;
        channel.now_ms()
    }
}

/// The B2 service witness result of P3, bound to the provisional session and generation
/// of the joined session it was taken over.
pub(crate) struct Witnessed<T> {
    session: Session,
    value: T,
}

impl<T> Witnessed<T> {
    /// Binds `value`, produced by the B2 witness over `session`, to that session.
    ///
    /// # Errors
    ///
    /// A session that was never assembled by a join.
    pub(crate) fn of(session: &ActorSession, value: T) -> Result<Self> {
        Ok(Self {
            session: session.readiness()?,
            value,
        })
    }

    /// A witness result bound to an arbitrary session, to prove the join refuses it.
    #[cfg(test)]
    pub(crate) fn bound_to(session: Session, value: T) -> Self {
        Self { session, value }
    }
}

/// A joined session and its P3 result. The session owns the registered pair: closing or
/// dropping it retires the actor subtree. Nothing is published yet.
pub(crate) struct Joined<'c, T> {
    pub(crate) session: Arc<ActorSession<'c>>,
    pub(crate) witness: T,
    pub(crate) provisional_to_p3: Duration,
    pub(crate) issuer_ready_to_p3: Duration,
    pub(crate) join_to_p3: Duration,
}

impl ActorRoute {
    /// The dual-proof join: `ready` must be this provisional session's own unexpired
    /// proof and `witness` (P3: the B2 service witness, ledger and qualifier) must succeed
    /// over the assembled session and name the same provisional session and generation.
    /// Both are consumed before anything is published. Any failure closes the assembled
    /// session and retires the provisional session and its pair.
    ///
    /// # Errors
    ///
    /// Either proof missing, crossed or expired, a failed P3, or any failed recheck, with any
    /// cleanup failure.
    pub(crate) fn join<'c, T>(
        &self,
        mut provisional: ProvisionalSession<'c>,
        ready: IssuerReadyProof,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
        witness: impl FnOnce(&ActorSession) -> Result<Witnessed<T>>,
    ) -> Result<Joined<'c, T>> {
        let joined = self.join_inner(&mut provisional, ready, deployment, stop, witness);
        match joined {
            Ok(joined) => Ok(joined),
            Err(error) => Err(with_cleanup(error, provisional.retire())),
        }
    }

    fn join_inner<'c, T>(
        &self,
        p: &mut ProvisionalSession<'c>,
        ready: IssuerReadyProof,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
        witness: impl FnOnce(&ActorSession) -> Result<Witnessed<T>>,
    ) -> Result<Joined<'c, T>> {
        let join_start = Instant::now();
        let (bound, issuer_ready_at) = p.ready.context("issuer-ready did not complete")?;
        ready.check(&bound, p.watched()?)?;
        let until = p.cutoff(ready.bound().cutoff_ms)?;
        p.live(until)?;
        self.recheck(p, deployment, stop, until)?;
        p.live(until)?;
        ready.check(&bound, p.watched()?)?;
        let mut session = self.assemble(p, bound, until)?;
        let outcome = witness(&session).and_then(|witnessed| {
            // Stop all three measurements at P3, before the final rechecks and proof spend.
            let completed = Instant::now();
            ensure!(
                witnessed.session == bound,
                "B2 witness for another provisional session or generation"
            );
            let (request, control) = session.lanes();
            p.check_lanes(until, &request, &control)?;
            self.recheck(p, deployment, stop, until)?;
            p.check_lanes(until, &request, &control)?;
            issuer_ready::spend(ready, &bound, p.watched()?)?;
            Ok((witnessed.value, completed))
        });
        match outcome {
            Ok((value, completed)) => {
                let pair = p.pair.take().context("registered pair retired")?;
                session.authority = p.authority.take();
                session.adopt(pair, p.registration.take());
                Ok(Joined {
                    session: Arc::new(session),
                    witness: value,
                    provisional_to_p3: completed.duration_since(p.until - super::PROVISIONAL),
                    issuer_ready_to_p3: completed.duration_since(issuer_ready_at),
                    join_to_p3: completed.duration_since(join_start),
                })
            }
            Err(error) => {
                session.close();
                Err(error)
            }
        }
    }

    /// The pinned record, the live deployment, cancellation, the window and the pair.
    fn recheck(
        &self,
        p: &mut ProvisionalSession,
        deployment: &dyn Fn() -> Result<DeploymentNow>,
        stop: &AtomicBool,
        until: Instant,
    ) -> Result<()> {
        super::lock_until(&self.custody, until)?.verify_enrollment(&p.enrollment)?;
        let pair = p.pair.as_ref().context("registered pair retired")?;
        let valid = self.still_valid(pair, deployment, stop, until);
        ensure!(Instant::now() < until, issuer_ready::READY_CUTOFF);
        valid
    }

    /// Moves the lanes and responder into an unpublished session with the original actor
    /// pidfd and the published P2 facts the B2 witness re-verifies.
    fn assemble<'c>(
        &self,
        p: &mut ProvisionalSession<'c>,
        bound: Session,
        until: Instant,
    ) -> Result<ActorSession<'c>> {
        let pair = p.pair.as_ref().context("registered pair retired")?;
        let (facts, pidfd) =
            with_pair(pair, until, |pair| Ok((pair.facts(), pair.actor_pidfd()?)))?;
        let request = p.request.take().context("request lane retired")?;
        let control = p.control.take().context("control lane retired")?;
        let published = Published {
            peer: request.peer_fd()?,
            root: super::lock_until(&self.custody, until)?.installed_root()?,
            pin: p.enrollment.pin()?,
            record: p.enrollment.bytes(),
            enrolled: p.enrolled.clone(),
            stage: (self.cfg.installation, self.cfg.principal.clone()),
            owner: self.cfg.owner,
            registered: facts,
            grant: p.record.grant(),
            readiness: bound,
        };
        let mut session = ActorSession::assemble(
            request,
            control,
            pidfd,
            Arc::clone(&self.clock),
            (p.epoch, facts.launch_id, facts.child.pid),
        );
        session.published = Some(Box::new(published));
        Ok(session)
    }
}
