//! B1, Role 3 (ADR 0101 M1; D2-2 PR C2): the root attestor's whole life after the entry.
//!
//! 1. Recheck the exact vector and empty environment, then require one root thread with
//!    NNP, zero securebits, an inherited seccomp filter, `B = E = P = 0x1c1` and `I = A =
//!    0`. A standalone run fails here and exits [`BODY_REFUSED`] before any socket.
//! 2. Draw a fresh nonce, drop `CAP_CHOWN` from the bounding set and then from E/P, and
//!    read back exactly `0x1c0` **before any registration traffic**.
//! 3. Connect to the root-only `launch.sock` as fd 3 with `SO_PASSCRED`; the peer is root
//!    and is this process's parent.
//! 4. Records 1–4: hello; the supervisor's bound activation, verified independently
//!    (supervisor placement, release manifest, both images, namespaces) and then against the
//!    live manager itself (both tasks' `GetUnitByPIDFD`, supervisor-only `MainPID`, the
//!    effective definition) before any owner ID or digest is trusted; this attestation with
//!    the held `arxd`; the bound go.
//! 5. Recheck the held `arxd` against its name, then NNP → no groups → owner GIDs → drop
//!    every bounding bit, `SETPCAP` included → owner UIDs → clear E/P/I/A, and read back all
//!    IDs, the empty group list and five zero sets.
//! 6. Clear `CLOEXEC` on fd 3 only and execute the held `arxd` as `["arxd", "b1-actor",
//!    "--unit-abi=d2-2"]` with an empty environment. A returning exec exits [`EXEC_FAILED`].
//!
//! Every step is a [`Kernel`] call, so each one's failure is tested to end without exec.
#![forbid(unsafe_code)]

use crate::protocol::{
    Activation, B1_REGISTERING, B1_START, B1Attest, B1Hello, BODY_REFUSED, Credentials, Digest,
    EXEC_FAILED, Go, Kind, Nonce, SupervisorAttest, Transcript,
};

/// Where the transition refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Vector,
    Profile,
    Nonce,
    ChownDrop,
    ChownReadback,
    Connect,
    Hello,
    Attestation,
    Supervisor,
    Manager,
    OwnEvidence,
    Arxd,
    Attest,
    Go,
    Name,
    NoNewPrivs,
    Groups,
    Gids,
    Bounding,
    Uids,
    Residual,
    Readback,
    Inherit,
}

/// How B1 ends when it does not become Role 4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Refused(Stage),
    ExecFailed,
}

impl Outcome {
    /// The process exit status: [`BODY_REFUSED`] or [`EXEC_FAILED`].
    #[must_use]
    pub const fn status(self) -> u8 {
        match self {
            Self::Refused(_) => BODY_REFUSED,
            Self::ExecFailed => EXEC_FAILED,
        }
    }
}

/// The connected registration peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    /// `SO_PEERCRED` PID and UID.
    pub pid: u32,
    pub uid: u32,
    /// `getppid()` at connect.
    pub parent: u32,
}

/// One received record and its single `SCM_CREDENTIALS` set.
pub struct Received<F> {
    pub bytes: Vec<u8>,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub fds: Vec<F>,
}

/// The kernel operations of the transition. A `false` or `None` is a refusal.
pub trait Kernel {
    type Fd;
    /// `argv == ["arxcovo-b1", "--unit-abi=d2-2"]` and `envp` is empty.
    fn vector_exact(&self) -> bool;
    /// `/proc/thread-self/status`, bounded.
    fn credentials(&mut self) -> Option<Credentials>;
    fn securebits(&mut self) -> Option<u32>;
    fn pid(&mut self) -> u32;
    /// This process's own start time in clock ticks.
    fn start_ticks(&mut self) -> Option<u64>;
    /// `CLOCK_MONOTONIC` now, in milliseconds.
    fn monotonic_ms(&mut self) -> Option<u64>;
    fn nonce(&mut self) -> Option<Nonce>;
    /// Removes `CAP_CHOWN` from the bounding set, then from E and P.
    fn drop_chown(&mut self) -> bool;
    /// `socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC)` as fd 3, `SO_PASSCRED`, connect,
    /// and the pinned peer (`SO_PEERCRED`, a live `SO_PEERPIDFD`, `getppid`).
    fn connect(&mut self) -> Option<Peer>;
    fn send(&mut self, record: &[u8], fds: &[&Self::Fd]) -> bool;
    /// Exactly one `kind` record with exactly `kind.rights()` descriptors and one
    /// credential set; any truncation, extra control or wrong length is `None`.
    fn receive(&mut self, kind: Kind) -> Option<Received<Self::Fd>>;
    /// The supervisor's independent evidence: its self-exe and four namespaces in record
    /// 2's descriptors, its placement as the unit's sole supervisor process, the invocation
    /// the manager published, the boot, the release manifest and this image's own digest.
    fn verify_supervisor(&mut self, attest: &SupervisorAttest, fds: &[Self::Fd]) -> bool;
    /// The live manager's own answers before the owner transition: with the supervisor's
    /// socket-derived pidfd and this task's own pidfd, `GetUnitByPIDFD` names the same
    /// enrolled `arxd.service` object and invocation, `MainPID` is the supervisor alone, and
    /// the effective definition is the hashed fragment and drop-in with no pending reload.
    fn manager_attests(&mut self, activation: &Activation) -> bool;
    /// `[self-exe, pid ns, user ns, cgroup ns, mnt ns]`.
    fn own_evidence(&mut self) -> Option<[Self::Fd; 5]>;
    /// The held installed `arxd`: no-follow component walk, root, single link, no group or
    /// other write, no set-ID, no file capability, a static PIE whose SHA-256 is `expected`.
    fn open_arxd(&mut self, expected: &Digest) -> Option<Self::Fd>;
    fn arxd_still_named(&mut self, held: &Self::Fd) -> bool;
    fn set_no_new_privs(&mut self) -> bool;
    fn clear_groups(&mut self) -> bool;
    fn set_gids(&mut self, gid: u32) -> bool;
    /// Drops every bounding bit, `CAP_SETPCAP` last.
    fn drop_bounding(&mut self) -> bool;
    fn set_uids(&mut self, uid: u32) -> bool;
    fn clear_capabilities(&mut self) -> bool;
    /// Clears `FD_CLOEXEC` on fd 3 only.
    fn inherit_registration(&mut self) -> bool;
    /// Executes `held` as Role 4; returns only on failure.
    fn exec(&mut self, held: &Self::Fd);
}

/// The profile B1 must start with.
#[must_use]
pub fn starting_profile(c: &Credentials, securebits: u32) -> bool {
    c.threads == 1
        && c.uid == Some(0)
        && c.gid == Some(0)
        && c.no_new_privs
        && c.filtered
        && securebits == 0
        && c.caps == (B1_START, B1_START, 0, B1_START, 0)
}

/// The profile after the `CAP_CHOWN` drop, before registration traffic.
#[must_use]
pub fn registering_profile(c: &Credentials, securebits: u32) -> bool {
    c.threads == 1
        && c.uid == Some(0)
        && c.gid == Some(0)
        && c.no_new_privs
        && c.filtered
        && securebits == 0
        && c.caps == (B1_REGISTERING, B1_REGISTERING, 0, B1_REGISTERING, 0)
}

/// The profile Role 4 inherits: the owner's four IDs, no groups, NNP and five zero sets.
#[must_use]
pub fn dropped_profile(c: &Credentials, securebits: u32, owner: (u32, u32)) -> bool {
    c.threads == 1
        && c.uid == Some(owner.0)
        && c.gid == Some(owner.1)
        && c.groups_empty
        && c.no_new_privs
        && c.filtered
        && securebits == 0
        && c.caps == (0, 0, 0, 0, 0)
}

fn need(ok: bool, stage: Stage) -> Result<(), Outcome> {
    if ok {
        Ok(())
    } else {
        Err(Outcome::Refused(stage))
    }
}

fn root_record<F>(r: &Received<F>, peer: &Peer) -> bool {
    (r.uid, r.gid, r.pid) == (0, 0, peer.parent)
}

/// Runs the transition. Returns only when B1 must exit: a refusal or a failed exec.
pub fn run<K: Kernel>(k: &mut K) -> Outcome {
    match attest_and_drop(k) {
        Ok(held) => {
            k.exec(&held);
            Outcome::ExecFailed
        }
        Err(outcome) => outcome,
    }
}

fn profile<K: Kernel>(k: &mut K) -> Option<(Credentials, u32)> {
    Some((k.credentials()?, k.securebits()?))
}

fn attest_and_drop<K: Kernel>(k: &mut K) -> Result<K::Fd, Outcome> {
    need(k.vector_exact(), Stage::Vector)?;
    let (c, bits) = profile(k).ok_or(Outcome::Refused(Stage::Profile))?;
    need(starting_profile(&c, bits), Stage::Profile)?;
    let nonce = k.nonce().ok_or(Outcome::Refused(Stage::Nonce))?;
    need(nonce != [0; 32], Stage::Nonce)?;
    need(k.drop_chown(), Stage::ChownDrop)?;
    let (c, bits) = profile(k).ok_or(Outcome::Refused(Stage::ChownReadback))?;
    need(registering_profile(&c, bits), Stage::ChownReadback)?;

    let peer = k.connect().ok_or(Outcome::Refused(Stage::Connect))?;
    need(
        peer.uid == 0 && peer.pid == peer.parent && peer.pid != 0,
        Stage::Connect,
    )?;
    let mut transcript = Transcript::stage_one();
    let hello = B1Hello { nonce }.encode();
    need(k.send(&hello, &[]), Stage::Hello)?;
    transcript.absorb(&hello);

    let received = k
        .receive(Kind::SupervisorAttest)
        .ok_or(Outcome::Refused(Stage::Attestation))?;
    let attest = SupervisorAttest::decode(&received.bytes)
        .map_err(|_| Outcome::Refused(Stage::Attestation))?;
    let own = k.pid();
    let a = attest.activation;
    need(
        root_record(&received, &peer)
            && received.fds.len() == Kind::SupervisorAttest.rights()
            && attest.echo == nonce
            && attest.challenge != [0; 32]
            && attest.challenge != nonce
            && a.well_formed()
            && a.supervisor_pid == peer.parent
            && a.child_pid == own
            && k.monotonic_ms().is_some_and(|now| now < a.deadline_ms),
        Stage::Attestation,
    )?;
    transcript.absorb(&received.bytes);
    need(
        k.verify_supervisor(&attest, &received.fds),
        Stage::Supervisor,
    )?;
    drop(received);
    need(k.manager_attests(&a), Stage::Manager)?;

    let evidence = k
        .own_evidence()
        .ok_or(Outcome::Refused(Stage::OwnEvidence))?;
    let held = k.open_arxd(&a.arxd).ok_or(Outcome::Refused(Stage::Arxd))?;
    let record = B1Attest {
        echo: attest.challenge,
        launch_id: a.launch_id,
        transcript: transcript.digest(),
        arxd: a.arxd,
    }
    .encode();
    let [exe, pid, user, cgroup, mnt] = &evidence;
    need(
        k.send(&record, &[exe, pid, user, cgroup, mnt, &held]),
        Stage::Attest,
    )?;
    transcript.absorb(&record);
    drop(evidence);

    let received = k.receive(Kind::Go).ok_or(Outcome::Refused(Stage::Go))?;
    let go = Go::decode(&received.bytes).map_err(|_| Outcome::Refused(Stage::Go))?;
    let ticks = k.start_ticks();
    need(
        root_record(&received, &peer)
            && received.fds.is_empty()
            && go.transcript == transcript.digest()
            && go.launch_id == a.launch_id
            && ticks == Some(go.child_start)
            && k.monotonic_ms().is_some_and(|now| now < a.deadline_ms),
        Stage::Go,
    )?;

    need(k.arxd_still_named(&held), Stage::Name)?;
    need(k.set_no_new_privs(), Stage::NoNewPrivs)?;
    need(k.clear_groups(), Stage::Groups)?;
    need(k.set_gids(a.owner.1), Stage::Gids)?;
    need(k.drop_bounding(), Stage::Bounding)?;
    need(k.set_uids(a.owner.0), Stage::Uids)?;
    need(k.clear_capabilities(), Stage::Residual)?;
    let (c, bits) = profile(k).ok_or(Outcome::Refused(Stage::Readback))?;
    need(dropped_profile(&c, bits, a.owner), Stage::Readback)?;
    need(k.inherit_registration(), Stage::Inherit)?;
    Ok(held)
}

#[cfg(test)]
#[path = "transition/tests.rs"]
mod tests;
