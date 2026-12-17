//! Phase 2 of the private registration channel: the one-shot `issuer-ready` challenge and
//! acknowledgement, records 10 and 11 (ADR 0101 "Ordering service readiness and TEST
//! admission" steps 3–4, D2-2 C5).
//!
//! Phase 1 (`arxcovo_b1::protocol`, records 1–9) is closed and unchanged: it ends at the
//! authenticated record 9 and hands both sides the retained, watched registration socket.
//! This is a **separate bounded codec** over that socket with exactly two records, no
//! rights in either:
//!
//! | # | Direction | Record | Rights | Sender credentials |
//! |---|---|---|---|---|
//! | 10 | S → Role 4 | challenge: [`Bound`] | 0 | root, the registered supervisor |
//! | 11 | Role 4 → S | ack: the same [`Bound`] and [`ready_digest`] of record 10 | 0 | owner, the registered birth child |
//!
//! Both share the Phase 1 header shape (`"ARXL" ‖ version ‖ kind ‖ 0 ‖ 0`) with kinds 10 and
//! 11 and fixed little-endian fields. Record 10 binds a fresh challenge, the registration
//! transcript (record 8's confirmation), both role IDs and process births, the generation,
//! the published enrollment and issuer epochs, the control-lane `Enrolled` session epoch,
//! the P1 writer epoch and a fresh cutoff capped by the enclosing open cutoff.
//!
//! Order: the supervisor arms its grant-only responder, writes the control-lane `Enrolled`
//! ([`SupervisorPhase::enrolled`]), then sends record 10. The actor, which checked before it
//! connected its control lane and again immediately before writing that lane's `Hello` that
//! nothing was waiting ([`ActorPhase::before_control`], [`ActorPhase::before_hello`]), reads
//! control `Enrolled`, opens its issuer (bounded grant reads only), receives record 10,
//! compares it with its own registration view and, inside VM visibility, with the anchored
//! enrollment record and live issuer scope, then sends record 11. The supervisor checks the
//! actual sender, the echo and digest, that nothing else is waiting, and rechecks the live
//! provisional session (all three lanes and the grant responder), the pair, record pin and
//! bytes, P1 epoch and deadline (the manager wait bounded by the Phase 2 cutoff); only then,
//! with the channel still quiet, the peer still live and the cutoff unexpired, does it mint
//! an [`IssuerReadyProof`].
//!
//! One reader per phase, one shot: any early, duplicate or trailing record, wrong sender,
//! rights, length, field, timeout, hangup, cancellation or failed recheck retires all
//! provisional state, and a failed cleanup is reported with the refusal. The proof grants
//! nothing by itself: the supervisor's join (PR D) spends it only together with the B2
//! service witness of the same provisional session and generation
//! ([`IssuerReadyProof::check`], [`spend`]). Deployment then checks the shipping record.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, anyhow, ensure};
use arxcovo_b1::protocol::{Digest, HEADER, Id, MAGIC, Nonce, VERSION};
use sha2::{Digest as _, Sha256};

/// Record 10's kind: the supervisor's challenge.
pub(crate) const CHALLENGE: u8 = 10;
/// Record 11's kind: the actor's acknowledgement.
pub(crate) const READY: u8 = 11;
/// The longest Phase 2 may run from record 10 before the enclosing open cutoff caps it.
pub(crate) const PHASE_LIMIT_MS: u64 = 5_000;

/// Keep cutoff failures distinguishable from other refusals without parsing diagnostics.
#[derive(Debug)]
pub(crate) struct JoinExpired(pub(crate) &'static str);

pub(crate) const READY_CUTOFF: JoinExpired = JoinExpired("issuer-ready cutoff");

impl std::fmt::Display for JoinExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for JoinExpired {}

const FIELDS: usize = 32 + 32 + 32 + 32 + 8 + 16 + 16 + 8 + 16 + 8;
/// Record 10's exact length.
pub(crate) const CHALLENGE_LEN: usize = HEADER + FIELDS;
/// Record 11's exact length.
pub(crate) const READY_LEN: usize = HEADER + FIELDS + 32;
/// The receive bound of either record (a longer one is truncation).
pub(crate) const MAX_LEN: usize = READY_LEN;

const READY_DOMAIN: &[u8] = b"arxcovo issuer-ready v1 record 11";

/// Deployment refusal after the dual-proof join.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) const PUBLICATION_CLOSED: &str = "shipping credential history refused";

/// One role: its registration ID (manager invocation or launch ID) and process birth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RoleId {
    pub(crate) id: Id,
    pub(crate) birth: Id,
}

/// One registered provisional session as both records bind it (everything except the fresh
/// challenge and cutoff).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Session {
    /// Record 8's confirmation over both Phase 1 stages.
    pub(crate) transcript: Digest,
    pub(crate) service: RoleId,
    pub(crate) actor: RoleId,
    pub(crate) generation: u64,
    pub(crate) enrollment: Id,
    pub(crate) issuer_epoch: Id,
    /// The control-lane `Enrolled` epoch.
    pub(crate) enrolled_epoch: u64,
    /// The original nonzero P1 writer epoch.
    pub(crate) writer_epoch: Id,
}

impl Session {
    /// Every identity nonzero and both roles distinct.
    pub(crate) fn coherent(&self) -> bool {
        let ids = [
            self.service.id,
            self.service.birth,
            self.actor.id,
            self.actor.birth,
            self.enrollment,
            self.issuer_epoch,
            self.writer_epoch,
        ];
        self.transcript != [0; 32]
            && ids.iter().all(|id| *id != [0; 16])
            && self.service.id != self.actor.id
            && self.service.birth != self.actor.birth
            && self.generation != 0
            && self.enrolled_epoch != 0
    }
}

/// Every field records 10 and 11 bind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Bound {
    pub(crate) challenge: Nonce,
    pub(crate) session: Session,
    /// The absolute Phase 2 cutoff in `CLOCK_MONOTONIC` milliseconds.
    pub(crate) cutoff_ms: u64,
}

/// What the actor knows of its own registration before record 10. The enrollment, issuer
/// and writer epochs are compared only inside VM visibility ([`ActorSide::confirm_issuer`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActorView {
    pub(crate) transcript: Digest,
    pub(crate) service: RoleId,
    pub(crate) actor: RoleId,
    pub(crate) generation: u64,
    pub(crate) enrolled_epoch: u64,
}

impl ActorView {
    fn matches(&self, s: &Session) -> bool {
        self.transcript == s.transcript
            && self.service == s.service
            && self.actor == s.actor
            && self.generation == s.generation
            && self.enrolled_epoch == s.enrolled_epoch
    }
}

/// The process birth identity: pid then start ticks, little endian, zero padded (the same
/// layout the enrollment record and the issuer's live scope use).
pub(crate) fn birth_id(pid: u32, start_ticks: u64) -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&start_ticks.to_le_bytes());
    id
}

fn header(kind: u8) -> [u8; HEADER] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, kind, 0, 0]
}

fn put_fields(out: &mut Vec<u8>, b: &Bound) {
    let s = &b.session;
    out.extend_from_slice(&b.challenge);
    out.extend_from_slice(&s.transcript);
    for role in [s.service, s.actor] {
        out.extend_from_slice(&role.id);
        out.extend_from_slice(&role.birth);
    }
    out.extend_from_slice(&s.generation.to_le_bytes());
    out.extend_from_slice(&s.enrollment);
    out.extend_from_slice(&s.issuer_epoch);
    out.extend_from_slice(&s.enrolled_epoch.to_le_bytes());
    out.extend_from_slice(&s.writer_epoch);
    out.extend_from_slice(&b.cutoff_ms.to_le_bytes());
}

struct In<'a>(&'a [u8]);

impl In<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        ensure!(self.0.len() >= N, "issuer-ready record length");
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        Ok(head.try_into()?)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    fn role(&mut self) -> Result<RoleId> {
        Ok(RoleId {
            id: self.take()?,
            birth: self.take()?,
        })
    }
}

fn take_fields(r: &mut In<'_>) -> Result<Bound> {
    let challenge = r.take()?;
    let transcript = r.take()?;
    let (service, actor) = (r.role()?, r.role()?);
    let generation = r.u64()?;
    let (enrollment, issuer_epoch) = (r.take()?, r.take()?);
    let enrolled_epoch = r.u64()?;
    let writer_epoch = r.take()?;
    let cutoff_ms = r.u64()?;
    Ok(Bound {
        challenge,
        session: Session {
            transcript,
            service,
            actor,
            generation,
            enrollment,
            issuer_epoch,
            enrolled_epoch,
            writer_epoch,
        },
        cutoff_ms,
    })
}

/// The body of `bytes` when it is exactly one record of `kind` and length `len`.
fn body(bytes: &[u8], kind: u8, len: usize) -> Result<&[u8]> {
    ensure!(bytes.len() == len, "record {kind} length");
    ensure!(bytes[..HEADER] == header(kind), "record {kind} header");
    Ok(&bytes[HEADER..])
}

/// Encodes record 10.
pub(crate) fn encode_challenge(b: &Bound) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHALLENGE_LEN);
    out.extend_from_slice(&header(CHALLENGE));
    put_fields(&mut out, b);
    out
}

/// Decodes exactly one record 10.
///
/// # Errors
///
/// Any other length, magic, version, kind, reserved byte or field width.
pub(crate) fn decode_challenge(bytes: &[u8]) -> Result<Bound> {
    let mut r = In(body(bytes, CHALLENGE, CHALLENGE_LEN)?);
    let bound = take_fields(&mut r)?;
    ensure!(r.0.is_empty(), "record 10 trailing bytes");
    Ok(bound)
}

/// Record 11's digest: a fixed domain over the whole record 10 it acknowledges.
pub(crate) fn ready_digest(challenge: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(READY_DOMAIN);
    h.update(
        u64::try_from(challenge.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    h.update(challenge);
    h.finalize().into()
}

/// Encodes record 11 for the record 10 bytes `challenge` that decoded to `b`.
pub(crate) fn encode_ready(b: &Bound, challenge: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(READY_LEN);
    out.extend_from_slice(&header(READY));
    put_fields(&mut out, b);
    out.extend_from_slice(&ready_digest(challenge));
    out
}

/// Decodes exactly one record 11: the echoed fields and the digest.
///
/// # Errors
///
/// As [`decode_challenge`].
pub(crate) fn decode_ready(bytes: &[u8]) -> Result<(Bound, Digest)> {
    let mut r = In(body(bytes, READY, READY_LEN)?);
    let bound = take_fields(&mut r)?;
    let digest = r.take()?;
    ensure!(r.0.is_empty(), "record 11 trailing bytes");
    Ok((bound, digest))
}

/// One record as received, with its single credential set and its rights count.
pub(crate) struct Packet {
    pub(crate) bytes: Vec<u8>,
    pub(crate) sender: Credentials,
    pub(crate) rights: usize,
}

/// `SCM_CREDENTIALS` of one record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Credentials {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// The retained registration `SOCK_SEQPACKET` channel of one side.
pub(crate) trait Channel {
    /// The actor accepted control `Enrolled`. Its live census may now see record 10.
    fn expect_challenge(&mut self);
    /// One whole record of at most [`MAX_LEN`] bytes before the absolute `cutoff_ms`.
    /// Truncation, unknown or surplus controls, a missing credential set, EOF, hangup and the
    /// cutoff refuse.
    fn receive(&mut self, cutoff_ms: u64) -> Result<Packet>;
    fn send(&mut self, record: &[u8]) -> Result<()>;
    /// Nothing unread and no hangup or error now.
    fn quiet(&mut self) -> Result<()>;
    /// The peer's original live pidfd still names the channel's `SO_PEERPIDFD` task.
    fn peer_live(&mut self) -> Result<()>;
    /// `CLOCK_MONOTONIC` milliseconds.
    fn now_ms(&mut self) -> Result<u64>;
}

fn sender_ok(p: &Packet, expected: Credentials, len: usize) -> Result<()> {
    ensure!(
        p.sender == expected && p.rights == 0 && p.bytes.len() == len,
        "issuer-ready sender, rights or length"
    );
    Ok(())
}

/// The typed result of a verified record 11, bound to one provisional session and
/// generation. Only [`SupervisorPhase::run`] creates it; it is neither `Clone` nor `Copy`.
#[derive(Debug)]
pub(crate) struct IssuerReadyProof {
    bound: Bound,
}

impl IssuerReadyProof {
    pub(crate) fn bound(&self) -> &Bound {
        &self.bound
    }

    /// Spends the one-shot proof.
    fn into_bound(self) -> Bound {
        self.bound
    }

    /// Checks, without spending it, that this proof is `session`'s own and unexpired at
    /// `now_ms`.
    ///
    /// # Errors
    ///
    /// A crossed session or generation, or an expired proof.
    pub(crate) fn check(&self, session: &Session, now_ms: u64) -> Result<()> {
        ensure!(
            self.bound.session == *session,
            "issuer-ready proof for another provisional session"
        );
        ensure!(
            now_ms < self.bound.cutoff_ms,
            JoinExpired("issuer-ready proof expired")
        );
        Ok(())
    }
}

/// Spends the one-shot proof at the join (PR D): it must be `session`'s own and unexpired at
/// `now_ms`; the caller joins it with the B2 service witness of the same session.
///
/// # Errors
///
/// A crossed session or generation, or an expired proof. The proof is spent either way.
pub(crate) fn spend(ready: IssuerReadyProof, session: &Session, now_ms: u64) -> Result<Bound> {
    ready.check(session, now_ms)?;
    Ok(ready.into_bound())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Registered,
    /// Actor only: checked quiet before connecting its control lane.
    Quiet,
    /// Actor only: checked quiet again immediately before writing its control `Hello`.
    Hello,
    Enrolled,
    Done,
    Retired,
}

/// The supervisor's provisional services during Phase 2.
pub(crate) trait SupervisorSide {
    fn channel(&mut self) -> Result<&mut dyn Channel>;
    fn nonce(&mut self) -> Result<Nonce>;
    /// The live provisional session (all three lanes and the grant responder), the live pair
    /// (manager and census, the manager's wait bounded by `cutoff_ms`), the record pin and
    /// bytes, the P1 writer epoch and policy, and cancellation.
    fn recheck(&mut self, cutoff_ms: u64) -> Result<()>;
    /// Retires all provisional state: lanes, responder and the pair (kill, drain, reap).
    fn retire(&mut self) -> Result<()>;
}

/// The actor's provisional services during Phase 2.
pub(crate) trait ActorSide {
    fn channel(&mut self) -> Result<&mut dyn Channel>;
    /// The live link census and manager validity.
    fn revalidate(&mut self) -> Result<()>;
    /// Opens the anchored enrollment record and compares the live issuer scope with
    /// `bound` inside VM visibility, under an enrollment-only context ending at its cutoff.
    fn confirm_issuer(&mut self, bound: &Bound) -> Result<()>;
    /// Retires all provisional state of the link.
    fn retire(&mut self) -> Result<()>;
}

/// Combines a refusal with the result of its cleanup: a cleanup failure is attached, never
/// dropped.
pub(crate) fn with_cleanup(error: anyhow::Error, cleanup: Result<()>) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(failed) if error.is::<JoinExpired>() => {
            error.context(format!("cleanup failed: {failed:#}"))
        }
        Err(failed) => anyhow!("{error:#}; cleanup failed: {failed:#}"),
    }
}

/// The supervisor's one-shot Phase 2.
#[derive(Debug)]
pub(crate) struct SupervisorPhase(State);

impl SupervisorPhase {
    pub(crate) fn new() -> Self {
        Self(State::Registered)
    }

    /// The control-lane `Enrolled` was written (the grant-only responder was armed first).
    ///
    /// # Errors
    ///
    /// Any other state.
    pub(crate) fn enrolled(&mut self) -> Result<()> {
        ensure!(self.0 == State::Registered, "control Enrolled out of order");
        self.0 = State::Enrolled;
        Ok(())
    }

    /// Sends record 10 for `session` and verifies record 11 from `actor`, under a fresh
    /// cutoff capped by `open_cutoff_ms`. Any failure retires `side` and this phase.
    ///
    /// # Errors
    ///
    /// Not enrolled or already run, or any refused check, with any cleanup failure.
    pub(crate) fn run(
        &mut self,
        side: &mut dyn SupervisorSide,
        session: &Session,
        actor: Credentials,
        open_cutoff_ms: u64,
    ) -> Result<IssuerReadyProof> {
        let ran = match self.0 {
            State::Enrolled => supervise(side, session, actor, open_cutoff_ms),
            State::Registered => Err(anyhow!("record 10 before control Enrolled")),
            _ => Err(anyhow!("issuer-ready is one-shot")),
        };
        match ran {
            Ok(proof) => {
                self.0 = State::Done;
                Ok(proof)
            }
            Err(error) => {
                self.0 = State::Retired;
                Err(with_cleanup(error, side.retire()))
            }
        }
    }
}

fn supervise(
    side: &mut dyn SupervisorSide,
    session: &Session,
    actor: Credentials,
    open_cutoff_ms: u64,
) -> Result<IssuerReadyProof> {
    ensure!(session.coherent(), "issuer-ready session facts");
    // Nothing may precede record 10: an early or unsolicited actor record refuses.
    side.channel()?
        .quiet()
        .context("unsolicited record before 10")?;
    let now = side.channel()?.now_ms()?;
    ensure!(now < open_cutoff_ms, JoinExpired("open cutoff"));
    let cutoff_ms = now
        .checked_add(PHASE_LIMIT_MS)
        .context("cutoff overflow")?
        .min(open_cutoff_ms);
    let challenge = side.nonce()?;
    ensure!(
        challenge != [0; 32] && challenge != session.transcript,
        "issuer-ready challenge"
    );
    let bound = Bound {
        challenge,
        session: *session,
        cutoff_ms,
    };
    let record = encode_challenge(&bound);
    side.recheck(cutoff_ms)?;
    side.channel()?.peer_live()?;
    side.channel()?.send(&record)?;

    let packet = side.channel()?.receive(cutoff_ms)?;
    sender_ok(&packet, actor, READY_LEN)?;
    let (echo, digest) = decode_ready(&packet.bytes)?;
    ensure!(
        echo == bound && digest == ready_digest(&record),
        "record 11 binding"
    );
    let channel = side.channel()?;
    channel.peer_live()?;
    ensure!(channel.now_ms()? < cutoff_ms, READY_CUTOFF);
    // One record 11 only: a duplicate or trailing record refuses.
    channel.quiet().context("record after 11")?;
    side.recheck(cutoff_ms)?;
    // The recheck may wait on the manager: a record or hangup that arrived meanwhile, a
    // changed peer or the cutoff passing refuses, sampled fresh after it.
    let channel = side.channel()?;
    channel.peer_live()?;
    channel.quiet().context("record after 11")?;
    ensure!(channel.now_ms()? < cutoff_ms, READY_CUTOFF);
    Ok(IssuerReadyProof { bound })
}

/// The actor's one-shot Phase 2.
#[derive(Debug)]
pub(crate) struct ActorPhase {
    state: State,
    view: Option<ActorView>,
}

impl ActorPhase {
    pub(crate) fn new() -> Self {
        Self {
            state: State::Registered,
            view: None,
        }
    }

    /// Just before the control lane's `Hello`: the supervisor cannot yet send record 10, so
    /// anything waiting on the registration channel is early and refuses.
    ///
    /// # Errors
    ///
    /// Out of order or a waiting record; either retires `side`.
    pub(crate) fn before_control(&mut self, side: &mut dyn ActorSide) -> Result<()> {
        let checked = (|| {
            ensure!(self.state == State::Registered, "issuer-ready out of order");
            side.channel()?
                .quiet()
                .context("record 10 before control Enrolled")
        })();
        self.settle(side, checked.map(|()| State::Quiet))
    }

    /// Immediately before the control lane's `Hello` is written, after its preamble: the
    /// supervisor sends record 10 only after it read that `Hello`, so a record queued while
    /// the preamble was withheld is still early and refuses before `Hello` is written.
    ///
    /// # Errors
    ///
    /// Out of order or a waiting record; either retires `side`.
    pub(crate) fn before_hello(&mut self, side: &mut dyn ActorSide) -> Result<()> {
        let checked = (|| {
            ensure!(self.state == State::Quiet, "issuer-ready out of order");
            side.channel()?
                .quiet()
                .context("record 10 before control Hello")
        })();
        self.settle(side, checked.map(|()| State::Hello))
    }

    /// The control lane's `Enrolled` was read and accepted.
    ///
    /// # Errors
    ///
    /// Out of order or no registration channel. Either retires `side`.
    pub(crate) fn enrolled(&mut self, side: &mut dyn ActorSide, view: ActorView) -> Result<()> {
        let checked = if self.state == State::Hello {
            side.channel().map(|channel| {
                self.view = Some(view);
                // Record 10 may already be queued when the issuer-opening censuses run.
                channel.expect_challenge();
                State::Enrolled
            })
        } else {
            Err(anyhow!("control Enrolled out of order"))
        };
        self.settle(side, checked)
    }

    /// Receives record 10 from `supervisor`, verifies it against this registration and the
    /// live issuer, and sends record 11. Returns the acknowledged binding.
    ///
    /// # Errors
    ///
    /// Out of order or any refused check; retires `side`.
    pub(crate) fn answer(
        &mut self,
        side: &mut dyn ActorSide,
        supervisor: Credentials,
    ) -> Result<Bound> {
        let answered = match (self.state, self.view) {
            (State::Enrolled, Some(view)) => acknowledge(side, &view, supervisor),
            (State::Done, _) => Err(anyhow!("issuer-ready is one-shot")),
            _ => Err(anyhow!("record 10 before control Enrolled")),
        };
        let bound = answered.as_ref().ok().copied();
        self.settle(side, answered.map(|_| State::Done))?;
        bound.context("issuer-ready")
    }

    fn settle(&mut self, side: &mut dyn ActorSide, next: Result<State>) -> Result<()> {
        match next {
            Ok(state) => {
                self.state = state;
                Ok(())
            }
            Err(error) => {
                self.state = State::Retired;
                Err(with_cleanup(error, side.retire()))
            }
        }
    }
}

fn acknowledge(
    side: &mut dyn ActorSide,
    view: &ActorView,
    supervisor: Credentials,
) -> Result<Bound> {
    let started = side.channel()?.now_ms()?;
    let wait = started
        .checked_add(PHASE_LIMIT_MS)
        .context("cutoff overflow")?;
    let packet = side.channel()?.receive(wait)?;
    sender_ok(&packet, supervisor, CHALLENGE_LEN)?;
    let bound = decode_challenge(&packet.bytes)?;
    let now = side.channel()?.now_ms()?;
    ensure!(
        bound.challenge != [0; 32]
            && bound.challenge != bound.session.transcript
            && bound.session.coherent()
            && view.matches(&bound.session),
        "record 10 binding"
    );
    // A fresh bounded cutoff: in the future and no later than this phase's own limit.
    ensure!(
        now < bound.cutoff_ms && bound.cutoff_ms <= wait,
        "record 10 cutoff"
    );
    side.channel()?.peer_live()?;
    side.revalidate()?;
    side.confirm_issuer(&bound)?;
    side.revalidate()?;
    let channel = side.channel()?;
    channel.peer_live()?;
    // One record 10 only: a duplicate refuses.
    channel.quiet().context("record after 10")?;
    ensure!(channel.now_ms()? < bound.cutoff_ms, "issuer-ready cutoff");
    channel.send(&encode_ready(&bound, &packet.bytes))?;
    Ok(bound)
}

/// The Linux registration channel.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod kernel;
#[cfg(test)]
mod tests;
