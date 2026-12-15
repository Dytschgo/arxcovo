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
//! The result is an opaque [`RegisteredLink`]: it holds the socket, the parent pidfd, both
//! monitors and the generation object, and does nothing but wait for EOF, then exits 0.
//! No P2 byte is read or written here; Phase 2 belongs to C5.
#![forbid(unsafe_code)]

use super::registration::Received;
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
    /// Blocks until the supervisor closes the channel.
    fn wait_eof(&mut self) -> bool;
}

/// The Role 4 side of a completed registration: opaque, holding the original handles.
pub(crate) struct RegisteredLink<F> {
    monitor: F,
    received: Vec<F>,
    activation: Activation,
    confirmation: Digest,
    confirmed: Confirmed,
}

impl<F> RegisteredLink<F> {
    /// Read-only evidence: the authenticated activation and confirmed fields.
    pub(crate) fn evidence(&self) -> (&Activation, &Digest, &Confirmed) {
        (&self.activation, &self.confirmation, &self.confirmed)
    }

    /// The retained handles: this actor's monitor and record 8's two descriptors.
    pub(crate) fn handles(&self) -> (&F, &[F]) {
        (&self.monitor, &self.received)
    }
}

/// Role 4's whole body. Returns the process exit status: 0 after a registration and EOF,
/// [`BODY_REFUSED`] for any refusal.
pub(crate) fn run<A: Actor>(k: &mut A) -> u8 {
    match register(k) {
        Some(link) => {
            let ended = k.wait_eof();
            drop(link);
            if ended { 0 } else { BODY_REFUSED }
        }
        None => BODY_REFUSED,
    }
}

fn from_parent<F>(r: &Received<F>, parent: u32, kind: Kind) -> bool {
    kind.from_supervisor()
        && r.pid == parent
        && (r.uid, r.gid) == (0, 0)
        && r.fds.len() == kind.rights()
        && r.bytes.len() == kind.wire_len()
}

/// Records 5–9.
pub(crate) fn register<A: Actor>(k: &mut A) -> Option<RegisteredLink<A::Fd>> {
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
    Some(RegisteredLink {
        monitor,
        received: r8.fds,
        activation: a,
        confirmation: bound,
        confirmed: f,
    })
}
