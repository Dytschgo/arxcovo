//! The supervisor's state machine, B1's real transition and Role 4's body, run against each
//! other over an in-memory nine-record channel. Descriptors are `u32` tokens.
use super::*;
use crate::service::launch::{
    eligibility::{Binding, Cell, EligibilitySink, Snapshot, encode},
    role4::{self, Actor},
};
use arxcovo_b1::{
    protocol::{
        B1_REGISTERING, B1_START, BODY_REFUSED, CLOCK_MONOTONIC, Credentials, Id, SupervisorAttest,
    },
    transition::{self, Kernel, Outcome, Peer},
};
use std::sync::{
    Arc, Mutex,
    mpsc::{Receiver, Sender, channel},
};

const SUPERVISOR: u32 = 50;
const CHILD: u32 = 100;
const OWNER: (u32, u32) = (1000, 1001);
const START: u64 = 4242;
const ARXD: Digest = [0xad; 32];
const B1: Digest = [0xb1; 32];
/// The launch ID minted before the spawn and carried by the birth child.
const BIRTH_ID: [u8; 16] = [1; 16];

/// One record in flight: bytes, sender `(pid, uid, gid)` and descriptor tokens.
type Packet = (Vec<u8>, (u32, u32, u32), Vec<u32>);

fn activation() -> Activation {
    Activation {
        launch_id: BIRTH_ID,
        invocation: [2; 16],
        boot: [3; 16],
        installation: [4; 16],
        release: [5; 32],
        unit_definition: [6; 32],
        arxd: ARXD,
        b1: B1,
        closure: arxcovo_b1::protocol::launch_closure(&B1, &ARXD),
        owner: OWNER,
        supervisor_pid: SUPERVISOR,
        child_pid: CHILD,
        clock: CLOCK_MONOTONIC,
        supervisor_start: 77,
        deadline_ms: 9000,
        supervisor_image: (3, 33),
        namespaces: [(4, 40), (4, 41), (4, 42), (4, 43)],
        leaf: (5, 6, 60),
    }
}

/// What the supervisor fake may be told to get wrong.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    LateNine,
    BadActorEvidence,
    CustodyAtSeven,
    DelegateFails,
    ForgedConfirm,
    RootSendsFive,
    EarlyRecordTen,
    PerfDenied,
    /// A valid record 9, then an unsolicited record 10 before C5.
    UnsolicitedAfterNine,
    /// A valid record 9, then the child hangs up.
    HangupAfterNine,
    /// A second connection is pending on `launch.sock`.
    DuplicateConnection,
    /// The activation's launch ID is not the one minted before the spawn.
    WrongLaunchId,
    /// The eligibility source is bound to another original main start.
    UnboundActivation,
    /// Only the unit revision changed since the slot was created, same invocation.
    UnitRevisionChanged,
    /// The eligibility source is not `Closed`.
    StillEligible,
    /// A refusal whose cleanup cannot be proven.
    CleanupFails,
    /// The supervisor writes to the retained channel after record 9, before C5.
    SupervisorTrafficAfterNine,
    /// `launch.sock`'s name cannot be retired after record 9 (failed unlink or sync).
    RetireFails,
    /// An otherwise valid owner record 5 whose sender is another task: only the PID differs.
    WrongTaskFive,
    /// Role 4 invalidates its registered link before serving it.
    InvalidatedLink,
    /// The supervisor writes to the retained channel after Role 4 handed its link to the
    /// lane authority (after record 9 and the handoff census), before C5.
    SupervisorTrafficAfterHandoff,
}

/// Another task than the birth child, with the owner's IDs.
const OTHER_TASK: u32 = CHILD + 1;

/// The source the supervisor fake is bound to: `Closed`, the activation's invocation, boot,
/// supervisor PID and start ticks, unless `fault` says otherwise.
fn source(fault: Fault) -> Source {
    let cell = Cell::bound(
        SUPERVISOR,
        Binding {
            invocation: [2; 16],
            boot: [3; 16],
            // The slot pins the revision it was created under; the activation reads [6; 32].
            unit_revision: if fault == Fault::UnitRevisionChanged {
                [7; 32]
            } else {
                [6; 32]
            },
            main_start: if fault == Fault::UnboundActivation {
                78
            } else {
                77
            },
        },
    );
    let state = if fault == Fault::StillEligible {
        eligibility::State::Eligible
    } else {
        eligibility::State::Closed
    };
    cell.commit(encode(Snapshot { revision: 2, state }).unwrap())
        .unwrap();
    Arc::new(cell)
}

/// Faults whose channel event follows record 9: the fake waits for it deterministically.
fn after_nine(fault: Fault) -> bool {
    matches!(fault, Fault::UnsolicitedAfterNine | Fault::HangupAfterNine)
}

struct Wire {
    tx: Sender<Packet>,
    rx: Receiver<Packet>,
}

impl Wire {
    fn pair() -> (Self, Self) {
        let (a, b) = channel();
        let (c, d) = channel();
        (Wire { tx: a, rx: d }, Wire { tx: c, rx: b })
    }
    fn receive(&self, kind: Kind) -> Option<Packet> {
        let (bytes, creds, fds) = self
            .rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .ok()?;
        (bytes.len() == kind.wire_len() && fds.len() == kind.rights())
            .then_some((bytes, creds, fds))
    }
}

struct Supervisor {
    wire: Wire,
    fault: Fault,
    now: u64,
    log: Arc<Mutex<Vec<String>>>,
}

impl Supervisor {
    fn note(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.into());
    }
}

impl Side for Supervisor {
    type Fd = u32;

    fn birth_launch_id(&self) -> [u8; 16] {
        if self.fault == Fault::WrongLaunchId {
            [9; 16]
        } else {
            BIRTH_ID
        }
    }
    fn source(&self) -> Source {
        source(self.fault)
    }
    fn channel(&mut self) -> Result<Channel> {
        use std::sync::mpsc::RecvTimeoutError;
        if self.fault == Fault::DuplicateConnection {
            return Ok(Channel::Duplicate);
        }
        let wait = if after_nine(self.fault) { 5 } else { 0 };
        Ok(
            match self
                .wire
                .rx
                .recv_timeout(std::time::Duration::from_secs(wait))
            {
                Ok(_) => Channel::Unsolicited,
                Err(RecvTimeoutError::Disconnected) => Channel::HungUp,
                Err(RecvTimeoutError::Timeout) => Channel::Quiet,
            },
        )
    }
    fn retire_listener(&mut self) -> Result<()> {
        self.note("retire listener");
        ensure!(
            self.fault != Fault::RetireFails,
            "sync registration directory"
        );
        if self.fault == Fault::SupervisorTrafficAfterNine {
            let _ = self
                .wire
                .tx
                .send((vec![10; 4], (SUPERVISOR, 0, 0), Vec::new()));
        }
        Ok(())
    }

    fn receive(&mut self, kind: Kind) -> Result<Received<u32>> {
        let (bytes, (pid, uid, gid), fds) = self.wire.receive(kind).context("receive")?;
        if self.fault == Fault::LateNine && kind == Kind::Accepted {
            self.now = 9000;
        }
        Ok(Received {
            bytes,
            pid,
            uid,
            gid,
            fds,
        })
    }
    fn send(&mut self, record: &[u8], fds: &[&u32]) -> Result<()> {
        // Every record the supervisor puts on the wire, by kind; `run` splits these out.
        self.note(&format!("{SENT}{}", record[5]));
        let mut bytes = record.to_vec();
        if self.fault == Fault::ForgedConfirm && bytes[5] == Kind::Confirm as u8 {
            bytes[8] ^= 1;
        }
        self.wire
            .tx
            .send((bytes, (SUPERVISOR, 0, 0), fds.iter().map(|f| **f).collect()))
            .ok()
            .context("send")
    }
    fn now_ms(&mut self) -> Result<u64> {
        self.now += 1;
        Ok(self.now)
    }
    fn nonce(&mut self) -> Result<Nonce> {
        Ok([u8::try_from(self.now % 200).unwrap() + 10; 32])
    }
    fn activation(&mut self) -> Result<Activation> {
        Ok(activation())
    }
    fn supervisor_evidence(&mut self) -> Result<Vec<u32>> {
        Ok(vec![21, 22, 23, 24, 25])
    }
    fn child_start(&mut self) -> Result<u64> {
        Ok(START)
    }
    fn check_b1(&mut self, fds: Vec<u32>, _: &Activation) -> Result<()> {
        ensure!(fds == [31, 32, 33, 34, 35, 36], "B1 evidence");
        Ok(())
    }
    fn check_actor(&mut self, fds: Vec<u32>, _: &Activation) -> Result<()> {
        ensure!(
            self.fault != Fault::BadActorEvidence && fds == [40, 41, 42, 43, 44, 45],
            "actor evidence"
        );
        Ok(())
    }
    fn verify_custody(&mut self, point: Point) -> Result<()> {
        self.note(&format!("custody {point:?}"));
        ensure!(
            !(self.fault == Fault::CustodyAtSeven && point == Point::AtSeven),
            "custody"
        );
        Ok(())
    }
    fn generation(&mut self) -> Result<(u32, u64, CellIdentity)> {
        Ok((60, 7, (9, 90, 4096)))
    }
    fn supervisor_monitor(&mut self) -> Result<u32> {
        Ok(61)
    }
    fn delegate(&mut self) -> Result<()> {
        self.note("delegate");
        ensure!(
            !matches!(self.fault, Fault::DelegateFails | Fault::CleanupFails),
            "delegate"
        );
        Ok(())
    }
    fn final_check(&mut self, _: u64) -> Result<()> {
        self.note("final");
        Ok(())
    }
    fn census(&mut self) -> Result<()> {
        Ok(())
    }
    fn refuse(&mut self) -> Result<()> {
        self.note("refuse");
        ensure!(self.fault != Fault::CleanupFails, "subtree not drained");
        Ok(())
    }
}

/// B1 and then Role 4: the same task, before and after the held exec.
struct ChildTask {
    wire: Wire,
    fault: Fault,
    creds: Credentials,
    clock: u64,
    nonces: u8,
    execed: bool,
    /// The lane authority's census outcomes after handoff (post-handoff faults only).
    log: Arc<Mutex<Vec<String>>>,
    /// Tells the supervisor the link was handed off (post-handoff faults only).
    handed_off: Option<Sender<()>>,
    /// The served link's latch.
    latched: bool,
}

impl ChildTask {
    /// One live census of the served link, as the live lane authority runs it: the shared
    /// post-handoff predicate over the fake channel probe (any pending record is
    /// unsolicited; `wait` lets an injected write arrive deterministically), latched on
    /// refusal.
    fn served_census(&mut self, wait: u64) -> bool {
        use std::sync::mpsc::RecvTimeoutError;
        let rx = &self.wire.rx;
        let probe = || {
            Some(
                match rx.recv_timeout(std::time::Duration::from_secs(wait)) {
                    Ok(_) => Channel::Unsolicited,
                    Err(RecvTimeoutError::Disconnected) => Channel::HungUp,
                    Err(RecvTimeoutError::Timeout) => Channel::Quiet,
                },
            )
        };
        let live = role4::served_census(self.latched, probe, || true);
        self.latched |= !live;
        live
    }
    fn note(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.into());
    }
    fn sender(&self, record: &[u8]) -> (u32, u32, u32) {
        if self.fault == Fault::RootSendsFive || !self.execed {
            (CHILD, 0, 0)
        } else if self.fault == Fault::WrongTaskFive && record[5] == Kind::ActorHello as u8 {
            (OTHER_TASK, OWNER.0, OWNER.1)
        } else {
            (CHILD, OWNER.0, OWNER.1)
        }
    }
    fn put(&mut self, record: &[u8], fds: &[&u32]) -> bool {
        let creds = self.sender(record);
        self.wire
            .tx
            .send((record.to_vec(), creds, fds.iter().map(|f| **f).collect()))
            .is_ok()
    }
    fn take(&mut self, kind: Kind) -> Option<transition::Received<u32>> {
        let (bytes, (pid, uid, gid), fds) = self.wire.receive(kind)?;
        Some(transition::Received {
            bytes,
            pid,
            uid,
            gid,
            fds,
        })
    }
}

impl Kernel for ChildTask {
    type Fd = u32;
    fn vector_exact(&self) -> bool {
        true
    }
    fn credentials(&mut self) -> Option<Credentials> {
        Some(self.creds)
    }
    fn securebits(&mut self) -> Option<u32> {
        Some(0)
    }
    fn pid(&mut self) -> u32 {
        CHILD
    }
    fn start_ticks(&mut self) -> Option<u64> {
        Some(START)
    }
    fn monotonic_ms(&mut self) -> Option<u64> {
        self.clock += 1;
        Some(self.clock)
    }
    fn nonce(&mut self) -> Option<Nonce> {
        self.nonces += 1;
        Some([self.nonces + 100; 32])
    }
    fn drop_chown(&mut self) -> bool {
        self.creds.caps = (B1_REGISTERING, B1_REGISTERING, 0, B1_REGISTERING, 0);
        true
    }
    fn connect(&mut self) -> Option<Peer> {
        Some(Peer {
            pid: SUPERVISOR,
            uid: 0,
            parent: SUPERVISOR,
        })
    }
    fn send(&mut self, record: &[u8], fds: &[&u32]) -> bool {
        self.put(record, fds)
    }
    fn receive(&mut self, kind: Kind) -> Option<transition::Received<u32>> {
        self.take(kind)
    }
    fn verify_supervisor(&mut self, _: &SupervisorAttest, fds: &[u32]) -> bool {
        fds == [21, 22, 23, 24, 25]
    }
    fn manager_attests(&mut self, a: &Activation) -> bool {
        *a == activation()
    }
    fn own_evidence(&mut self) -> Option<[u32; 5]> {
        Some([31, 32, 33, 34, 35])
    }
    fn open_arxd(&mut self, expected: &Digest) -> Option<u32> {
        (*expected == ARXD).then_some(36)
    }
    fn arxd_still_named(&mut self, held: &u32) -> bool {
        *held == 36
    }
    fn set_no_new_privs(&mut self) -> bool {
        true
    }
    fn clear_groups(&mut self) -> bool {
        self.creds.groups_empty = true;
        true
    }
    fn set_gids(&mut self, gid: u32) -> bool {
        self.creds.gid = Some(gid);
        true
    }
    fn drop_bounding(&mut self) -> bool {
        self.creds.caps.3 = 0;
        true
    }
    fn set_uids(&mut self, uid: u32) -> bool {
        self.creds.uid = Some(uid);
        true
    }
    fn clear_capabilities(&mut self) -> bool {
        self.creds.caps = (0, 0, 0, 0, 0);
        true
    }
    fn inherit_registration(&mut self) -> bool {
        true
    }
    fn exec(&mut self, held: &u32) {
        self.execed = *held == 36;
    }
}

impl Actor for ChildTask {
    type Fd = u32;
    fn preconditions(&mut self) -> bool {
        self.execed
    }
    fn arm_monitor(&mut self) -> Option<u32> {
        (self.fault != Fault::PerfDenied).then_some(40)
    }
    fn pid(&mut self) -> u32 {
        CHILD
    }
    fn parent(&mut self) -> u32 {
        SUPERVISOR
    }
    fn owner(&mut self) -> (u32, u32) {
        OWNER
    }
    fn start_ticks(&mut self) -> Option<u64> {
        Some(START)
    }
    fn now_ms(&mut self) -> Option<u64> {
        self.monotonic_ms()
    }
    fn nonce(&mut self) -> Option<Nonce> {
        Kernel::nonce(self)
    }
    fn send(&mut self, record: &[u8], fds: &[&u32]) -> bool {
        let nine = record[5] == Kind::Accepted as u8;
        let mut ten = record.to_vec();
        ten[5] = 10;
        match self.fault {
            // An unsolicited Phase 2 record ahead of record 9, at record 9's length.
            Fault::EarlyRecordTen if nine => self.put(&ten, &[]) && self.put(record, fds),
            // A valid record 9, then an early record 10 before C5.
            Fault::UnsolicitedAfterNine if nine => self.put(record, fds) && self.put(&ten, &[]),
            Fault::HangupAfterNine if nine => {
                let sent = self.put(record, fds);
                // Dropping the only sender is the child's hangup.
                self.wire.tx = channel().0;
                sent
            }
            _ => self.put(record, fds),
        }
    }
    fn receive(&mut self, kind: Kind) -> Option<Received<u32>> {
        self.take(kind).map(|r| Received {
            bytes: r.bytes,
            pid: r.pid,
            uid: r.uid,
            gid: r.gid,
            fds: r.fds,
        })
    }
    fn observes(&mut self, a: &Activation, now: u64) -> bool {
        *a == activation() && now < a.deadline_ms
    }
    fn own_evidence(&mut self) -> Option<Vec<u32>> {
        Some(vec![41, 42, 43, 44, 45])
    }
    fn check_confirm(&mut self, fds: &[u32], f: &Confirmed) -> bool {
        fds == [61, 60] && f.generation == 7 && f.generation_object == (9, 90, 4096)
    }
    fn census(&mut self, received: &[u32], f: &Confirmed) -> bool {
        // The fake channel probe: any pending byte is unsolicited. The injected supervisor
        // write is waited for, so the refusal does not depend on scheduling.
        let wait = if self.fault == Fault::SupervisorTrafficAfterNine {
            5
        } else {
            0
        };
        let unsolicited = self
            .wire
            .rx
            .recv_timeout(std::time::Duration::from_secs(wait))
            .is_ok();
        !unsolicited && self.check_confirm(received, f)
    }
    fn release(&mut self) {}
    fn serve(&mut self, link: role4::Served<u32>) -> bool {
        // The live kernel hands every original handle to its lane authority.
        assert_eq!((link.monitor, &link.received[..]), (40, &[61, 60][..]));
        assert_eq!(link.confirmed.launch_id, link.activation.launch_id);
        // Record 8's confirmation is handed on: `issuer-ready` record 10 binds it (D2-2 C5).
        assert_ne!(link.confirmation, [0; 32]);
        if let Some(handed_off) = self.handed_off.take() {
            // The lane authority's census at handoff, then its next live census after the
            // supervisor's post-handoff write: refused and latched there, never left for
            // the final receive.
            let at_handoff = self.served_census(0);
            self.note(&format!("handoff census {at_handoff}"));
            handed_off.send(()).unwrap();
            let next = self.served_census(5);
            self.note(&format!("live census {next}"));
            let later = self.served_census(0);
            self.note(&format!("latched census {later}"));
            if !(at_handoff && next && later) {
                return false;
            }
        }
        self.wire.rx.recv().is_err()
    }
}

/// The log prefix of a record the supervisor sent.
const SENT: &str = "sent ";

struct Run {
    registered: Option<Evidence>,
    error: Option<String>,
    b1: Outcome,
    role4: Option<u8>,
    log: Vec<String>,
    /// The kinds of every record the supervisor sent, in order.
    sent: Vec<u8>,
}

/// Once Role 4 handed its link off, writes an unsolicited record on the retained channel.
fn inject_after_handoff(inject: Option<Sender<Packet>>, handoff: &Receiver<()>) {
    if let Some(inject) = inject {
        handoff
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        inject
            .send((vec![10; 4], (SUPERVISOR, 0, 0), Vec::new()))
            .unwrap();
    }
}

fn run(fault: Fault) -> Run {
    let (s, c) = Wire::pair();
    let log = Arc::new(Mutex::new(Vec::new()));
    // The supervisor side has returned (an invalidated link must not race its last checks).
    let (finished, supervisor_done) = std::sync::mpsc::channel::<()>();
    // A post-handoff fault keeps a writer on the retained channel and waits for the handoff.
    let after_handoff = fault == Fault::SupervisorTrafficAfterHandoff;
    let inject = after_handoff.then(|| s.tx.clone());
    let (handed_off, handoff) = channel::<()>();
    let handed_off = after_handoff.then_some(handed_off);
    let child_log = log.clone();
    let supervisor = Supervisor {
        wire: s,
        fault,
        now: 1000,
        log: log.clone(),
    };
    let child = std::thread::spawn(move || {
        let mut task = ChildTask {
            wire: c,
            fault,
            creds: Credentials {
                threads: 1,
                uid: Some(0),
                gid: Some(0),
                groups_empty: false,
                no_new_privs: true,
                filtered: true,
                caps: (B1_START, B1_START, 0, B1_START, 0),
            },
            clock: 1000,
            nonces: 0,
            execed: false,
            log: child_log,
            handed_off,
            latched: false,
        };
        let b1 = transition::run(&mut task);
        let role4 = if !task.execed {
            None
        } else if matches!(fault, Fault::PerfDenied | Fault::ForgedConfirm) {
            // The whole body, as the entry gate runs it.
            Some(role4::run(task))
        } else {
            Some(match role4::register(task) {
                Ok(mut link) => {
                    let Some((activation, confirmation, confirmed)) = link.evidence() else {
                        return (b1, Some(BODY_REFUSED));
                    };
                    let (activation, confirmation, confirmed) =
                        (*activation, *confirmation, *confirmed);
                    assert_ne!(confirmation, [0; 32]);
                    assert_eq!(
                        (confirmed.launch_id, confirmed.cutoff_ms, confirmed.leaf),
                        (
                            activation.launch_id,
                            activation.deadline_ms,
                            activation.leaf
                        )
                    );
                    let (monitor, received) = link.handles().expect("retained handles");
                    assert_eq!((*monitor, received), (40, &[61, 60][..]));
                    if fault == Fault::InvalidatedLink {
                        link.invalidate();
                        assert!(link.evidence().is_none() && link.handles().is_none());
                        let _ = supervisor_done.recv();
                    }
                    if link.serve() { 0 } else { BODY_REFUSED }
                }
                Err(_) => BODY_REFUSED,
            })
        };
        (b1, role4)
    });
    let (registered, error) = match register(supervisor) {
        Ok(mut pair) => {
            let evidence = pair.evidence().ok().copied();
            inject_after_handoff(inject, &handoff);
            // Dropping the pair (and its wire) is EOF for Role 4.
            drop(pair);
            (evidence, None)
        }
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    drop(finished);
    let (b1, role4) = child.join().unwrap();
    let (sent, log): (Vec<String>, Vec<String>) = log
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .partition(|e| e.starts_with(SENT));
    let sent = sent
        .iter()
        .map(|e| e[SENT.len()..].parse().unwrap())
        .collect();
    Run {
        registered,
        error,
        b1,
        role4,
        log,
        sent,
    }
}

#[test]
fn b1_role4_and_the_supervisor_complete_all_nine_records() {
    let run = run(Fault::None);
    let evidence = run.registered.expect("registered");
    assert_eq!(evidence.activation, activation());
    assert_eq!(
        evidence.activation.launch_id, BIRTH_ID,
        "the registered launch ID is the one minted before the spawn"
    );
    assert_eq!(evidence.confirmed.launch_id, BIRTH_ID);
    assert_eq!(evidence.child_start, START);
    assert_eq!(evidence.confirmed.cutoff_ms, activation().deadline_ms);
    assert_eq!(evidence.confirmed.generation_object, (9, 90, 4096));
    assert_eq!(
        run.b1,
        Outcome::ExecFailed,
        "the fake exec returns into Role 4"
    );
    assert_eq!(run.role4, Some(0));
    assert_eq!(
        run.sent,
        [2, 4, 6, 8],
        "the supervisor sends records 2, 4, 6 and 8"
    );
    assert_eq!(
        run.log,
        [
            "custody Accepted",
            "custody BeforeGo",
            "custody AtSeven",
            "custody AfterNine",
            "delegate",
            "final",
            "retire listener"
        ],
        "delegation only after record 9 and every custody point"
    );
}

#[test]
fn the_launch_id_is_minted_before_the_spawn_nonzero_and_never_the_invocation() {
    let invocation = [2; 16];
    let mut draws = vec![[0; 16], invocation, [7; 16]].into_iter();
    assert_eq!(
        mint_launch_id(|| draws.next().context("drawn"), &invocation).unwrap(),
        [7; 16]
    );
    assert!(mint_launch_id(|| Ok(invocation), &invocation).is_err());
    assert!(mint_launch_id(|| Ok([0; 16]), &invocation).is_err());
    assert!(mint_launch_id(|| bail!("no randomness"), &invocation).is_err());
    assert!(valid_launch_id(&BIRTH_ID, &invocation));
}

#[test]
fn a_wrong_launch_id_or_an_unbound_activation_refuses_before_record_one() {
    for fault in [
        Fault::WrongLaunchId,
        Fault::UnboundActivation,
        Fault::UnitRevisionChanged,
        Fault::StillEligible,
    ] {
        let run = run(fault);
        assert!(run.registered.is_none(), "{fault:?}");
        assert_eq!(run.log, ["custody Accepted", "refuse"], "{fault:?}");
        assert_eq!(run.role4, None, "{fault:?}: B1 never execs");
    }
}

#[test]
fn unsolicited_traffic_a_hangup_or_a_duplicate_after_record_nine_refuses_before_delegation() {
    for fault in [
        Fault::UnsolicitedAfterNine,
        Fault::HangupAfterNine,
        Fault::DuplicateConnection,
    ] {
        let run = run(fault);
        assert!(run.registered.is_none(), "{fault:?}");
        let error = run.error.unwrap();
        assert!(error.contains("at record 9"), "{fault:?}: {error}");
        assert_eq!(
            run.log,
            [
                "custody Accepted",
                "custody BeforeGo",
                "custody AtSeven",
                "custody AfterNine",
                "refuse"
            ],
            "{fault:?}"
        );
    }
}

#[test]
fn supervisor_traffic_after_record_nine_invalidates_role4s_link() {
    let run = run(Fault::SupervisorTrafficAfterNine);
    assert_eq!(
        run.role4,
        Some(BODY_REFUSED),
        "Role 4 lends nothing once its retained channel carries an unsolicited byte"
    );
}

/// Fix 3/3 C2: the record-nine regression after handoff. Registration completed and Role 4
/// handed its link to the lane authority over a quiet channel; the supervisor then writes
/// an unsolicited record. The next live census refuses on the quiet-channel predicate
/// itself (not the final receive after serving) and latches: a later census refuses too.
#[test]
fn supervisor_traffic_after_role4s_handoff_refuses_and_latches_the_live_census() {
    let run = run(Fault::SupervisorTrafficAfterHandoff);
    assert!(run.registered.is_some(), "the supervisor side registered");
    assert_eq!(
        run.log
            .iter()
            .filter(|e| e.contains("census"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "handoff census true",
            "live census false",
            "latched census false"
        ],
        "quiet at handoff, refused at the next live census, then latched"
    );
    assert_eq!(run.role4, Some(BODY_REFUSED));
}

#[test]
fn an_invalidated_role4_link_serves_nothing() {
    let run = run(Fault::InvalidatedLink);
    assert!(run.registered.is_some(), "the supervisor side registered");
    assert_eq!(
        run.role4,
        Some(BODY_REFUSED),
        "an invalidated link lends nothing and never reaches the lane authority"
    );
}

#[test]
fn a_cleanup_failure_is_returned_with_the_refusal() {
    let run = run(Fault::CleanupFails);
    assert!(run.registered.is_none());
    let error = run.error.unwrap();
    assert!(
        error.contains("delegate") && error.contains("cleanup failed: subtree not drained"),
        "{error}"
    );
    assert_eq!(run.log.last().map(String::as_str), Some("refuse"));
}

#[test]
fn a_failed_retirement_after_record_nine_refuses_and_the_pairs_cleanup_failure_surfaces() {
    let run = run(Fault::RetireFails);
    assert!(
        run.registered.is_none(),
        "no pair while launch.sock's name survives"
    );
    let error = run.error.unwrap();
    assert!(error.contains("sync registration directory"), "{error}");
    assert_eq!(
        &run.log[run.log.len() - 2..],
        ["retire listener", "refuse"],
        "the refusal still reaps and retires"
    );

    // A registered pair's explicit cleanup returns its retirement or drain failure.
    let (s, _c) = Wire::pair();
    let log = Arc::new(Mutex::new(Vec::new()));
    let pair = RegisteredPair {
        side: Supervisor {
            wire: s,
            fault: Fault::CleanupFails,
            now: 0,
            log: log.clone(),
        },
        source: source(Fault::None),
        evidence: Evidence {
            activation: activation(),
            child_start: START,
            stage_one: [0; 32],
            confirmation: [0; 32],
            confirmed: Confirmed {
                launch_id: BIRTH_ID,
                generation: 1,
                cutoff_ms: 1,
                leaf: (0, 0, 0),
                child_start: 1,
                generation_object: (0, 0, 0),
            },
        },
        invalid: false,
    };
    assert!(pair.cleanup().is_err(), "never a clean cleanup");
    assert_eq!(log.lock().unwrap().as_slice(), ["refuse"]);
}

#[test]
fn every_late_forged_or_unexpected_registration_refuses_and_drains() {
    for fault in [
        Fault::LateNine,
        Fault::BadActorEvidence,
        Fault::CustodyAtSeven,
        Fault::DelegateFails,
        Fault::ForgedConfirm,
        Fault::RootSendsFive,
        Fault::EarlyRecordTen,
        Fault::PerfDenied,
    ] {
        let run = run(fault);
        assert!(run.registered.is_none(), "{fault:?}");
        assert_eq!(
            run.log.last().map(String::as_str),
            Some("refuse"),
            "{fault:?}"
        );
        assert!(
            !run.log.iter().any(|e| e == "delegate") || fault == Fault::DelegateFails,
            "{fault:?} delegated: {:?}",
            run.log
        );
        if fault == Fault::PerfDenied {
            // Role 4 refuses before it sends record 5 or receives anything.
            assert_eq!(run.role4, Some(BODY_REFUSED));
            assert!(
                !run.log.iter().any(|e| e == "custody AtSeven"),
                "{:?}",
                run.log
            );
        }
        if fault == Fault::ForgedConfirm {
            assert_eq!(
                run.role4,
                Some(BODY_REFUSED),
                "Role 4 refuses a forged record 8"
            );
        }
    }
}

#[test]
fn an_owner_record_five_from_another_task_refuses_before_record_six() {
    // Record 5 is otherwise valid: the owner's IDs, its length and no descriptors, sent by
    // the real Role 4 body after B1's real transition. Only the sender PID is not the
    // birth child's, so only the PID comparison can refuse it.
    let run = run(Fault::WrongTaskFive);
    assert!(run.registered.is_none());
    let error = run.error.unwrap();
    assert!(
        error.contains("record ActorHello sender, rights or length"),
        "{error}"
    );
    assert_eq!(
        run.sent,
        [2, 4],
        "no record 6 (or later) after a record 5 from another task"
    );
    assert_eq!(
        run.log,
        ["custody Accepted", "custody BeforeGo", "refuse"],
        "the refusal cleans up and never delegates"
    );
    assert_eq!(run.b1, Outcome::ExecFailed, "B1 completed stage one");
    assert_eq!(run.role4, Some(BODY_REFUSED), "Role 4 never gets record 6");
}

#[test]
fn only_register_creates_a_pair_and_an_invalidated_pair_lends_nothing() {
    let (s, _c) = Wire::pair();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut pair = RegisteredPair {
        side: Supervisor {
            wire: s,
            fault: Fault::None,
            now: 0,
            log: log.clone(),
        },
        source: source(Fault::None),
        evidence: Evidence {
            activation: activation(),
            child_start: START,
            stage_one: [0; 32],
            confirmation: [0; 32],
            confirmed: Confirmed {
                launch_id: Id::default(),
                generation: 1,
                cutoff_ms: 1,
                leaf: (0, 0, 0),
                child_start: 1,
                generation_object: (0, 0, 0),
            },
        },
        invalid: false,
    };
    assert!(pair.evidence().is_ok());
    assert!(pair.source().is_ok());
    pair.invalidate();
    assert!(pair.evidence().is_err());
    assert!(pair.side().is_err());
    assert!(pair.source().is_err());
    pair.cleanup().unwrap();
    assert_eq!(log.lock().unwrap().as_slice(), ["refuse"]);
}

#[test]
fn a_registered_pair_census_needs_its_bound_source_and_a_quiet_channel() {
    let pair = |fault, source: Source| {
        let (s, c) = Wire::pair();
        let log = Arc::new(Mutex::new(Vec::new()));
        let pair = RegisteredPair {
            side: Supervisor {
                wire: s,
                fault,
                now: 0,
                log,
            },
            source,
            evidence: Evidence {
                activation: activation(),
                child_start: START,
                stage_one: [0; 32],
                confirmation: [0; 32],
                confirmed: Confirmed {
                    launch_id: BIRTH_ID,
                    generation: 1,
                    cutoff_ms: 1,
                    leaf: (0, 0, 0),
                    child_start: 1,
                    generation_object: (0, 0, 0),
                },
            },
            invalid: false,
        };
        (pair, c)
    };
    let (mut good, _child) = pair(Fault::None, source(Fault::None));
    assert!(good.evidence().is_ok());
    let (mut rebound, _child) = pair(Fault::None, source(Fault::UnboundActivation));
    assert!(rebound.evidence().is_err());
    // Only the unit revision differs from the slot's pin: every checked borrow refuses.
    let (mut revised, _child) = pair(Fault::None, source(Fault::UnitRevisionChanged));
    assert!(revised.evidence().is_err());
    assert!(revised.side().is_err() && revised.source().is_err());
    assert!(
        rebound.evidence().is_err(),
        "a failed census invalidates for good"
    );
    let (mut duplicate, _child) = pair(Fault::DuplicateConnection, source(Fault::None));
    assert!(duplicate.evidence().is_err());
    let (mut noisy, child) = pair(Fault::None, source(Fault::None));
    child
        .tx
        .send((vec![10], (CHILD, 0, 0), Vec::new()))
        .unwrap();
    assert!(
        noisy.evidence().is_err(),
        "unsolicited data after registration"
    );
    let (mut hung, child) = pair(Fault::None, source(Fault::None));
    drop(child);
    assert!(hung.evidence().is_err(), "hangup after registration");
}
