//! The supervisor's side of the nine-record M1 registration (ADR 0101, D2-2 C2).
//!
//! After the main TID's claim returns a born B1, an ordinary thread runs this transcript
//! over the accepted `launch.sock` connection. The wire, the record order and the exact
//! descriptor counts (`0/5/6/0/0/0/6/2/0`) are `arxcovo_b1::protocol`'s. Every record's
//! sender is the birth child, as root for records 1 and 3 and as the owner for records 5,
//! 7 and 9. One absolute `CLOCK_MONOTONIC` deadline bounds the whole registration
//! through the authenticated record 9 and no later.
//!
//! The launch ID is minted once, before the spawn ([`mint_launch_id`]), travels with the
//! birth child and must be the activation's launch ID. The activation must also be the one
//! the read-only eligibility source is bound to (invocation, boot, the unit revision pinned
//! at slot creation, original main TID and its start ticks), read in a stable `Closed`
//! bracket, at registration and at every checked borrow of the pair.
//!
//! M1 custody stays root-only through record 9: the held leaf is re-verified (prepared,
//! sole child, threads, distinct supervisor placement) before the go, at record 7 and after
//! authenticating record 9. The retained channel must then be live and quiet (no hangup, no
//! unsolicited byte such as an early record 10) with no second pending connection on
//! `launch.sock`; only then is the workload branch delegated, every handle is checked once
//! more, the channel is checked again and the listener is retired. Any failure kills and
//! drains the held subtree, requires the reap and retires both listeners; a cleanup failure
//! is returned with the refusal, never dropped.
//!
//! The result is only an opaque [`RegisteredPair`]. It grants nothing: there is no P2
//! preamble, route acceptance, record publication or ledger here. Phase 2 (`issuer-ready`,
//! records 10–11) belongs to C5 and attaches to the retained socket.
#![forbid(unsafe_code)]

use super::eligibility::{self, EligibilitySource, State};
use anyhow::{Context, Result, bail, ensure};
use arxcovo_b1::protocol::{
    Accepted, Activation, ActorAttest, ActorChallenge, ActorHello, B1Attest, B1Hello, Confirm,
    Confirmed, Digest, Go, Kind, Nonce, SupervisorAttest, Transcript, confirmation,
};

/// One received record, already bounded to its exact length and descriptor count by the
/// transport.
pub(crate) struct Received<F> {
    pub(crate) bytes: Vec<u8>,
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) fds: Vec<F>,
}

/// `(device, inode, size)` of a sealed generation cell.
pub(crate) type CellIdentity = (u64, u64, u64);

/// Where custody is re-verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Point {
    /// Before the first record.
    Accepted,
    /// Before the go (record 4).
    BeforeGo,
    /// After record 7.
    AtSeven,
    /// After authenticating record 9, before delegation.
    AfterNine,
}

/// The retained channel's state, observed without consuming anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Channel {
    /// Open, nothing unread, no second connection pending.
    Quiet,
    /// Readable data nobody asked for (an early record 10, any byte).
    Unsolicited,
    /// Hangup, error or end of file.
    HungUp,
    /// A second connection is pending on the held `launch.sock` listener.
    Duplicate,
}

/// The read-only eligibility source a registration is bound to.
pub(crate) type Source = std::sync::Arc<dyn EligibilitySource + Send + Sync>;

/// Mints the one launch ID before the spawn: 16 random bytes, never zero and never the
/// manager's invocation. The birth child carries it; the activation must repeat it.
///
/// # Errors
///
/// No randomness, or eight draws without a valid ID.
pub(crate) fn mint_launch_id(
    mut random: impl FnMut() -> Result<[u8; 16]>,
    invocation: &[u8; 16],
) -> Result<[u8; 16]> {
    for _ in 0..8 {
        let id = random()?;
        if valid_launch_id(&id, invocation) {
            return Ok(id);
        }
    }
    bail!("launch ID")
}

/// A launch ID is nonzero and distinct from the invocation.
pub(crate) fn valid_launch_id(id: &[u8; 16], invocation: &[u8; 16]) -> bool {
    *id != [0; 16] && id != invocation
}

/// Every observation and handle of the supervisor side, owned by its implementation and
/// retained by the [`RegisteredPair`] it becomes.
pub(crate) trait Side {
    type Fd;

    /// The launch ID minted before the spawn and carried by the birth child.
    fn birth_launch_id(&self) -> [u8; 16];
    /// The activation's read-only eligibility source.
    fn source(&self) -> Source;
    /// The retained channel and the held listener, observed without consuming.
    fn channel(&mut self) -> Result<Channel>;
    /// Closes the held `launch.sock` listener once registration completed and retires its
    /// name under the listener custodian's lock (revalidated, exact unlink, parents
    /// synced). A failure refuses the registration.
    fn retire_listener(&mut self) -> Result<()>;

    fn receive(&mut self, kind: Kind) -> Result<Received<Self::Fd>>;
    fn send(&mut self, record: &[u8], fds: &[&Self::Fd]) -> Result<()>;
    fn now_ms(&mut self) -> Result<u64>;
    fn nonce(&mut self) -> Result<Nonce>;
    /// The activation facts: a fresh launch ID and every pinned observation.
    fn activation(&mut self) -> Result<Activation>;
    /// `[self-exe, pid ns, user ns, cgroup ns, mnt ns]` for record 2.
    fn supervisor_evidence(&mut self) -> Result<Vec<Self::Fd>>;
    /// The child's start ticks, read while its live birth pidfd brackets the read.
    fn child_start(&mut self) -> Result<u64>;
    /// Record 3's descriptors: B1's image is the release B1, its namespaces are ours, and the
    /// held `arxd` is the release `arxd`. Retains the held `arxd` image.
    fn check_b1(&mut self, fds: Vec<Self::Fd>, a: &Activation) -> Result<()>;
    /// Record 7's descriptors: a valid armed exec monitor of the child, the release `arxd`
    /// image, and our namespaces. Retains the monitor and image.
    fn check_actor(&mut self, fds: Vec<Self::Fd>, a: &Activation) -> Result<()>;
    fn verify_custody(&mut self, point: Point) -> Result<()>;
    /// Creates and retains a fresh sealed generation cell (the sole writer mapping and a
    /// separate lock description); returns an independent read-only description of it for
    /// record 8, the generation and the cell's `(dev, ino, size)`.
    fn generation(&mut self) -> Result<(Self::Fd, u64, CellIdentity)>;
    /// A duplicate of the supervisor's armed exec monitor for record 8.
    fn supervisor_monitor(&mut self) -> Result<Self::Fd>;
    /// Delegates the workload branch (M1) after record 9.
    fn delegate(&mut self) -> Result<()>;
    /// The final pre-return check: delegated leaf, exclusivity, both pidfds and monitors,
    /// the generation cell, the deadline and the channel.
    fn final_check(&mut self, deadline_ms: u64) -> Result<()>;
    /// The live self-census of a registered pair.
    fn census(&mut self) -> Result<()>;
    /// Kills the held subtree, requires the reap and the drain, and retires both listeners
    /// and their names under the custodian's lock.
    ///
    /// # Errors
    ///
    /// Any cleanup or retirement step that could not be proven; every step is still
    /// attempted.
    fn refuse(&mut self) -> Result<()>;
}

/// Authenticated registration evidence. Only [`register`] creates it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Evidence {
    pub(crate) activation: Activation,
    pub(crate) child_start: u64,
    pub(crate) stage_one: Digest,
    pub(crate) confirmation: Digest,
    pub(crate) confirmed: Confirmed,
}

/// The opaque result of a completed registration. It owns every original handle (inside
/// `S`) and the activation's read-only eligibility source, and lends its evidence only after
/// a live self-census bracketed by that source.
pub(crate) struct RegisteredPair<S: Side> {
    side: S,
    source: Source,
    evidence: Evidence,
    invalid: bool,
}

impl<S: Side> RegisteredPair<S> {
    /// The evidence, after a live census of every handle and a quiet channel, bracketed by
    /// two equal reads of the bound eligibility source. An invalidated or failed pair lends
    /// nothing.
    ///
    /// # Errors
    ///
    /// The pair was invalidated or its census failed (which invalidates it).
    pub(crate) fn evidence(&mut self) -> Result<&Evidence> {
        ensure!(!self.invalid, "registered pair invalidated");
        let (side, a) = (&mut self.side, &self.evidence.activation);
        let source: &dyn EligibilitySource = &*self.source;
        let census = bound(&*self.source, a).and_then(|()| {
            eligibility::bracket(Some(source), |_| {
                side.census()?;
                quiet(side, "registered pair")
            })
        });
        if let Err(error) = census {
            self.invalid = true;
            return Err(error);
        }
        Ok(&self.evidence)
    }

    /// The bound read-only eligibility source, under the same census.
    ///
    /// # Errors
    ///
    /// As [`Self::evidence`].
    pub(crate) fn source(&mut self) -> Result<&Source> {
        self.evidence()?;
        Ok(&self.source)
    }

    /// The retained side, for C3/C5 to attach to. Same census as [`Self::evidence`].
    ///
    /// # Errors
    ///
    /// As [`Self::evidence`].
    pub(crate) fn side(&mut self) -> Result<&S> {
        self.evidence()?;
        Ok(&self.side)
    }

    /// Permanently invalidates the pair; later borrows refuse.
    pub(crate) fn invalidate(&mut self) {
        self.invalid = true;
    }

    /// Explicit cleanup: kills the held subtree, requires the reap and the drain, and
    /// retires both listeners and their names under the custodian's lock the pair holds.
    ///
    /// # Errors
    ///
    /// Any cleanup or retirement step that could not be proven.
    pub(crate) fn cleanup(mut self) -> Result<()> {
        self.invalid = true;
        self.side.refuse()
    }
}

/// Runs records 1–9 over `side`. Any failure refuses the whole launch.
///
/// # Errors
///
/// The first failed check, with any cleanup failure attached; the held subtree has been
/// killed and its reap attempted.
pub(crate) fn register<S: Side>(mut side: S) -> Result<RegisteredPair<S>> {
    match transcript(&mut side) {
        Ok(evidence) => Ok(RegisteredPair {
            source: side.source(),
            side,
            evidence,
            invalid: false,
        }),
        Err(error) => match side.refuse() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(format!("cleanup failed: {cleanup:#}"))),
        },
    }
}

/// The activation is the one `source` is bound to, read in a stable bracket: the manager
/// invocation, the boot, the unit revision pinned at slot creation, the original main TID
/// (the supervisor PID) and its start ticks.
fn bound(source: &(dyn EligibilitySource + Send + Sync), a: &Activation) -> Result<()> {
    let read: &dyn EligibilitySource = source;
    eligibility::bracket(Some(read), |state| {
        let binding = source.binding().context("eligibility binding")?;
        ensure!(
            state == State::Closed
                && binding.invocation == a.invocation
                && binding.boot == a.boot
                && binding.unit_revision == a.unit_definition
                && source.main() == a.supervisor_pid
                && binding.main_start == a.supervisor_start,
            "activation not bound to the eligibility snapshot"
        );
        Ok(())
    })
}

fn quiet<S: Side>(side: &mut S, at: &str) -> Result<()> {
    match side.channel()? {
        Channel::Quiet => Ok(()),
        other => bail!("registration channel {other:?} at {at}"),
    }
}

fn from_child<F>(r: &Received<F>, a: &Activation, kind: Kind) -> Result<()> {
    let ids = if kind.from_owner() { a.owner } else { (0, 0) };
    ensure!(
        !kind.from_supervisor()
            && r.pid == a.child_pid
            && (r.uid, r.gid) == ids
            && r.fds.len() == kind.rights()
            && r.bytes.len() == kind.wire_len(),
        "record {kind:?} sender, rights or length"
    );
    Ok(())
}

fn before<S: Side>(side: &mut S, a: &Activation) -> Result<()> {
    ensure!(side.now_ms()? < a.deadline_ms, "registration deadline");
    Ok(())
}

fn transcript<S: Side>(side: &mut S) -> Result<Evidence> {
    side.verify_custody(Point::Accepted)?;
    let a = side.activation()?;
    ensure!(
        a.well_formed()
            && valid_launch_id(&a.launch_id, &a.invocation)
            && a.launch_id == side.birth_launch_id(),
        "activation facts or launch ID"
    );
    bound(&*side.source(), &a)?;
    let one = stage_one(side, &a)?;
    stage_two(side, &a, &one)
}

/// What stage one (records 1–4) fixes for stage two.
struct StageOne {
    nonces: [Nonce; 2],
    child_start: u64,
    digest: Digest,
}

/// Records 1–4: stage one, B1 as root.
fn stage_one<S: Side>(side: &mut S, a: &Activation) -> Result<StageOne> {
    let a = *a;
    let mut one = Transcript::stage_one();
    let r1 = side.receive(Kind::B1Hello)?;
    from_child(&r1, &a, Kind::B1Hello)?;
    let hello = B1Hello::decode(&r1.bytes).ok().context("record 1")?;
    ensure!(hello.nonce != [0; 32], "record 1 nonce");
    one.absorb(&r1.bytes);

    let challenge = fresh(side, &[hello.nonce])?;
    let r2 = SupervisorAttest {
        echo: hello.nonce,
        challenge,
        activation: a,
    }
    .encode();
    let evidence = side.supervisor_evidence()?;
    ensure!(
        evidence.len() == Kind::SupervisorAttest.rights(),
        "record 2 evidence"
    );
    side.send(&r2, &evidence.iter().collect::<Vec<_>>())?;
    drop(evidence);
    one.absorb(&r2);

    let r3 = side.receive(Kind::B1Attest)?;
    from_child(&r3, &a, Kind::B1Attest)?;
    let attest = B1Attest::decode(&r3.bytes).ok().context("record 3")?;
    ensure!(
        attest.echo == challenge
            && attest.launch_id == a.launch_id
            && attest.transcript == one.digest()
            && attest.arxd == a.arxd,
        "record 3 binding"
    );
    one.absorb(&r3.bytes);
    side.check_b1(r3.fds, &a)?;
    before(side, &a)?;

    side.verify_custody(Point::BeforeGo)?;
    let child_start = side.child_start()?;
    ensure!(child_start != 0, "child start ticks");
    let r4 = Go {
        transcript: one.digest(),
        launch_id: a.launch_id,
        child_start,
    }
    .encode();
    before(side, &a)?;
    side.send(&r4, &[])?;
    one.absorb(&r4);
    Ok(StageOne {
        nonces: [hello.nonce, challenge],
        child_start,
        digest: one.digest(),
    })
}

/// Records 5–9: stage two, Role 4 as the owner.
fn stage_two<S: Side>(side: &mut S, a: &Activation, one: &StageOne) -> Result<Evidence> {
    let (a, child_start, stage_one) = (*a, one.child_start, one.digest);
    let [hello_nonce, first_challenge] = one.nonces;
    let r5 = side.receive(Kind::ActorHello)?;
    from_child(&r5, &a, Kind::ActorHello)?;
    let actor = ActorHello::decode(&r5.bytes).ok().context("record 5")?;
    ensure!(
        actor.nonce != [0; 32] && actor.nonce != hello_nonce,
        "record 5 nonce"
    );
    let mut two = Transcript::stage_two(&stage_one);
    two.absorb(&r5.bytes);

    let challenge = fresh(side, &[hello_nonce, first_challenge, actor.nonce])?;
    let r6 = ActorChallenge {
        echo: actor.nonce,
        challenge,
        stage_one,
        child_start,
        activation: a,
    }
    .encode();
    side.send(&r6, &[])?;
    two.absorb(&r6);

    let r7 = side.receive(Kind::ActorAttest)?;
    from_child(&r7, &a, Kind::ActorAttest)?;
    let attest = ActorAttest::decode(&r7.bytes).ok().context("record 7")?;
    ensure!(
        attest.echo == challenge
            && attest.launch_id == a.launch_id
            && attest.transcript == two.digest(),
        "record 7 binding"
    );
    two.absorb(&r7.bytes);
    side.check_actor(r7.fds, &a)?;
    side.verify_custody(Point::AtSeven)?;
    before(side, &a)?;

    let (reader, generation, object) = side.generation()?;
    ensure!(generation != 0, "generation");
    let confirmed = Confirmed {
        launch_id: a.launch_id,
        generation,
        cutoff_ms: a.deadline_ms,
        leaf: a.leaf,
        child_start,
        generation_object: object,
    };
    let bound = confirmation(&two.digest(), &confirmed);
    let monitor = side.supervisor_monitor()?;
    let r8 = Confirm {
        confirmation: bound,
        fields: confirmed,
    }
    .encode();
    side.send(&r8, &[&monitor, &reader])?;
    drop((monitor, reader));

    let r9 = side.receive(Kind::Accepted)?;
    from_child(&r9, &a, Kind::Accepted)?;
    let accepted = Accepted::decode(&r9.bytes).ok().context("record 9")?;
    ensure!(
        accepted.confirmation == bound && accepted.cutoff_ms == a.deadline_ms,
        "record 9 binding"
    );
    // A completion at or after the cutoff is late, however valid.
    before(side, &a)?;
    side.verify_custody(Point::AfterNine)?;
    // Nothing may follow record 9 before C5: no byte, no hangup, no second connection.
    quiet(side, "record 9")?;
    side.delegate()?;
    side.final_check(a.deadline_ms)?;
    quiet(side, "return")?;
    side.retire_listener()?;
    Ok(Evidence {
        activation: a,
        child_start,
        stage_one,
        confirmation: bound,
        confirmed,
    })
}

fn fresh<S: Side>(side: &mut S, used: &[Nonce]) -> Result<Nonce> {
    let nonce = side.nonce()?;
    if nonce == [0; 32] || used.contains(&nonce) {
        bail!("nonce reuse");
    }
    Ok(nonce)
}

#[cfg(test)]
mod tests;
