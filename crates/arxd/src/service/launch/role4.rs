//! Role 4: the `arxd b1-actor` body B1 executes into (ADR 0101 Proof 3, D2-2 C2).
//!
//! B1's held exec leaves exactly one inherited descriptor, the registration socket at fd 3.
//! Role 4 restores `CLOEXEC` on it immediately, checks its parent, its single thread, its
//! inherited filter, zero securebits and its dropped owner profile, and arms its own exec
//! monitor before it receives anything or could fork; a perf denial refuses with exit 7.
//! It then runs records 5–9: it authenticates the supervisor's record 6 against what it can
//! observe itself (its parent, its own image, namespaces, start ticks and placement, the
//! release, unit, boot and invocation, the clock domain and an unexpired deadline) and
//! record 8's confirmation, monitor and read-only generation object against the transcript.
//!
//! The result is an opaque [`RegisteredLink`]. It owns the actor kernel (the socket, the
//! parent pidfd from the socket's own `SO_PEERPIDFD` and the original monitor) and record 8's
//! supervisor monitor and read-only generation object. Every borrow is checked: a live
//! census (quiet channel, live parent, live monitors, unchanged generation object) first, and
//! a failed census invalidates the link for good. Both explicit cleanup and a refusal
//! release every handle. After a live census the body hands the link to the actor's
//! provisional P2 lane authority (D2-2 C3), then waits for EOF and exits 0. After that
//! handoff every live census still requires the quiet channel ([`served_census`]): C3
//! admits no registration traffic after record 9.
#![forbid(unsafe_code)]

use super::registration::{Channel, Received};
use arxcovo_b1::protocol::{
    Accepted, Activation, ActorAttest, ActorChallenge, ActorHello, BODY_REFUSED, Confirm,
    Confirmed, Digest, Kind, Nonce, Transcript, confirmation,
};

/// Role 4's kernel, replaceable by tests.
pub(crate) trait Actor {
    type Fd;
    /// fd 3 is a valid exclusive connected Unix `SOCK_SEQPACKET` socket, now `CLOEXEC`; the
    /// parent is live and pinned; this is the only thread; the inherited filter, zero
    /// securebits and the dropped owner profile hold.
    fn preconditions(&mut self) -> bool;
    /// Arms this thread's exec monitor before any receive or fork. `None` on perf denial.
    fn arm_monitor(&mut self) -> Option<Self::Fd>;
    fn pid(&mut self) -> u32;
    fn parent(&mut self) -> u32;
    fn owner(&mut self) -> (u32, u32);
    fn start_ticks(&mut self) -> Option<u64>;
    fn now_ms(&mut self) -> Option<u64>;
    fn nonce(&mut self) -> Option<Nonce>;
    fn send(&mut self, record: &[u8], fds: &[&Self::Fd]) -> bool;
    fn receive(&mut self, kind: Kind) -> Option<Received<Self::Fd>>;
    /// The independent observations of record 6's activation.
    fn observes(&mut self, a: &Activation, now_ms: u64) -> bool;
    /// `[self-exe, pid ns, user ns, cgroup ns, mnt ns]` for record 7.
    fn own_evidence(&mut self) -> Option<Vec<Self::Fd>>;
    /// Record 8's descriptors: a valid supervisor exec monitor and the sealed read-only
    /// generation object with `fields`' identity, size and generation.
    fn check_confirm(&mut self, fds: &[Self::Fd], fields: &Confirmed) -> bool;
    /// The live census of a registered link: the channel is open with nothing unsolicited
    /// pending, the parent pidfd and this actor's monitor are live, and record 8's
    /// descriptors still pass [`Self::check_confirm`].
    fn census(&mut self, received: &[Self::Fd], fields: &Confirmed) -> bool;
    /// Closes the socket and the parent pidfd and drops this actor's monitor.
    fn release(&mut self);
    /// After a live census of the registered link: the actor's provisional P2 body over
    /// every original handle (D2-2 C3), then the end of the channel. `true` only for a
    /// clean end; any byte instead of EOF is a refusal.
    fn serve(&mut self, link: Served<Self::Fd>) -> bool;
}

/// The Role 4 side of a completed registration: opaque, owning the actor kernel and every
/// original handle. Only [`register`] creates one.
pub(crate) struct RegisteredLink<A: Actor> {
    actor: A,
    monitor: A::Fd,
    received: Vec<A::Fd>,
    activation: Activation,
    confirmation: Digest,
    confirmed: Confirmed,
    invalid: bool,
}

impl<A: Actor> RegisteredLink<A> {
    fn census(&mut self) -> bool {
        if !self.invalid && !self.actor.census(&self.received, &self.confirmed) {
            self.invalid = true;
        }
        !self.invalid
    }

    /// Read-only evidence after a live census: the authenticated activation and confirmed
    /// fields. An invalidated or failed link lends nothing.
    pub(crate) fn evidence(&mut self) -> Option<(&Activation, &Digest, &Confirmed)> {
        self.census()
            .then_some((&self.activation, &self.confirmation, &self.confirmed))
    }

    /// The retained handles after a live census: this actor's monitor and record 8's
    /// supervisor monitor and read-only generation object.
    pub(crate) fn handles(&mut self) -> Option<(&A::Fd, &[A::Fd])> {
        self.census().then_some((&self.monitor, &self.received))
    }

    /// Permanently invalidates the link; later borrows refuse.
    pub(crate) fn invalidate(&mut self) {
        self.invalid = true;
    }

    /// Serves the registered link after a live census, handing every original handle and
    /// the authenticated evidence to the actor's lane authority (D2-2 C3). A failed census
    /// serves nothing. Every path releases every handle.
    pub(crate) fn serve(mut self) -> bool {
        if !self.census() {
            self.cleanup();
            return false;
        }
        let Self {
            mut actor,
            monitor,
            received,
            activation,
            confirmation,
            confirmed,
            ..
        } = self;
        let served = actor.serve(Served {
            monitor,
            received,
            activation,
            confirmation,
            confirmed,
        });
        actor.release();
        served
    }

    /// Explicit cleanup: drops record 8's descriptors and releases the actor's handles.
    pub(crate) fn cleanup(mut self) {
        self.invalid = true;
        self.received.clear();
        self.actor.release();
    }
}

/// What a live-censused [`RegisteredLink`] hands its actor's lane authority: this actor's
/// original monitor, record 8's supervisor monitor and generation object, and the
/// authenticated activation, record 8's confirmation (bound again by `issuer-ready`
/// record 10, D2-2 C5) and confirmed fields.
pub(crate) struct Served<F> {
    pub(crate) monitor: F,
    pub(crate) received: Vec<F>,
    pub(crate) activation: Activation,
    pub(crate) confirmation: Digest,
    pub(crate) confirmed: Confirmed,
}

/// One live census of a served link after handoff (ADR 0101 (c), D2-2 C3): the predicate
/// every borrow of the actor's lane authority runs. C3 admits no registration traffic
/// after record 9, so the retained registration channel must still be [`Channel::Quiet`],
/// the registration census's own predicate and not merely open: an unsolicited byte
/// refuses exactly like a hangup or a failed probe (`None`). A latched link refuses
/// without probing; `kernel` (the remaining live checks) runs only over a quiet channel,
/// and the channel is probed again after it, so traffic that arrives during the kernel
/// checks refuses this census. The caller latches every refusal, so a later census
/// refuses even once the byte is gone.
pub(crate) fn served_census(
    latched: bool,
    channel: impl Fn() -> Option<Channel>,
    kernel: impl FnOnce() -> bool,
) -> bool {
    let quiet = || channel() == Some(Channel::Quiet);
    !latched && quiet() && kernel() && quiet()
}

/// Role 4's whole body. Returns the process exit status: 0 after a registration and EOF,
/// [`BODY_REFUSED`] for any refusal. Every path releases every handle.
pub(crate) fn run<A: Actor>(k: A) -> u8 {
    match register(k) {
        Ok(link) => {
            if link.serve() {
                0
            } else {
                BODY_REFUSED
            }
        }
        Err(mut k) => {
            k.release();
            BODY_REFUSED
        }
    }
}

fn from_parent<F>(r: &Received<F>, parent: u32, kind: Kind) -> bool {
    kind.from_supervisor()
        && r.pid == parent
        && (r.uid, r.gid) == (0, 0)
        && r.fds.len() == kind.rights()
        && r.bytes.len() == kind.wire_len()
}

/// Records 5–9. A refusal hands the actor back so its handles can be released.
pub(crate) fn register<A: Actor>(mut k: A) -> Result<RegisteredLink<A>, A> {
    match records(&mut k) {
        Some((monitor, received, activation, confirmation, confirmed)) => Ok(RegisteredLink {
            actor: k,
            monitor,
            received,
            activation,
            confirmation,
            confirmed,
            invalid: false,
        }),
        None => Err(k),
    }
}

type Registered<F> = (F, Vec<F>, Activation, Digest, Confirmed);

fn records<A: Actor>(k: &mut A) -> Option<Registered<A::Fd>> {
    if !k.preconditions() {
        return None;
    }
    let monitor = k.arm_monitor()?;
    let (own, parent, owner) = (k.pid(), k.parent(), k.owner());
    let nonce = k.nonce().filter(|n| *n != [0; 32])?;
    let r5 = ActorHello { nonce }.encode();
    k.send(&r5, &[]).then_some(())?;

    let r6 = k.receive(Kind::ActorChallenge)?;
    let challenge = ActorChallenge::decode(&r6.bytes).ok()?;
    let a = challenge.activation;
    let now = k.now_ms()?;
    (from_parent(&r6, parent, Kind::ActorChallenge)
        && challenge.echo == nonce
        && challenge.challenge != [0; 32]
        && challenge.challenge != nonce
        && challenge.stage_one != [0; 32]
        && a.well_formed()
        && a.supervisor_pid == parent
        && a.child_pid == own
        && a.owner == owner
        && k.start_ticks() == Some(challenge.child_start)
        && k.observes(&a, now))
    .then_some(())?;
    let mut two = Transcript::stage_two(&challenge.stage_one);
    two.absorb(&r5);
    two.absorb(&r6.bytes);

    let evidence = k.own_evidence()?;
    let r7 = ActorAttest {
        echo: challenge.challenge,
        launch_id: a.launch_id,
        transcript: two.digest(),
    }
    .encode();
    let mut fds = vec![&monitor];
    fds.extend(evidence.iter());
    (fds.len() == Kind::ActorAttest.rights() && k.send(&r7, &fds)).then_some(())?;
    drop(evidence);
    two.absorb(&r7);

    let r8 = k.receive(Kind::Confirm)?;
    let confirm = Confirm::decode(&r8.bytes).ok()?;
    let f = confirm.fields;
    let bound = confirmation(&two.digest(), &f);
    (from_parent(&r8, parent, Kind::Confirm)
        && confirm.confirmation == bound
        && f.launch_id == a.launch_id
        && f.generation != 0
        && f.cutoff_ms == a.deadline_ms
        && f.leaf == a.leaf
        && f.child_start == challenge.child_start
        && k.now_ms().is_some_and(|now| now < f.cutoff_ms)
        && k.check_confirm(&r8.fds, &f))
    .then_some(())?;
    let r9 = Accepted {
        confirmation: bound,
        cutoff_ms: f.cutoff_ms,
    }
    .encode();
    k.send(&r9, &[]).then_some(())?;
    Some((monitor, r8.fds, a, bound, f))
}
