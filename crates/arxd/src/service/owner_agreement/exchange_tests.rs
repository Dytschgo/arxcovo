//! Inert synthetic observations only. No sockets, manager, clock or accounts.
pub(super) use super::lookup::tests::Fixture as Script;
use super::lookup::tests::{
    Call as LookupCall, Evidence, LOGIN,
    paired::{GROUPS, PASSWD, checked, provider},
};
use super::*;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
const CLIENT: Credentials = Credentials {
    pid: 11,
    uid: 21,
    gid: 31,
};
const SERVICE: Credentials = Credentials {
    pid: 12,
    uid: 22,
    gid: 32,
};
pub(super) const EPOCH: Epoch = Epoch {
    boot: [3; 16],
    release: [4; 32],
};
pub(super) const CALL: Call<'static> = Call {
    operation: Operation::Bind,
    challenge: [7; 32],
    epoch: EPOCH,
    deadline_ns: 100,
    local_uid: 1061,
    local_gid: 1072,
    login: "fixture",
};
pub(super) const BIND: Site<'static> = Site::Bind("fixture");
const FILES: [FileId; 2] = [FileId { dev: 1, ino: 1 }, FileId { dev: 1, ino: 2 }];
pub(super) const VIEW: View<'static> = View {
    epoch: EPOCH,
    policy: [8; 32],
    candidate_launch: [9; 32],
    service_launch: [10; 32],
    files: Files {
        held: FILES,
        named: FILES,
        passwd: PASSWD,
        group: GROUPS,
    },
};
fn unit(id: &str, value: u8) -> Unit {
    Unit {
        object: format!("/org/freedesktop/systemd1/unit/{id}_2eservice"),
        id: format!("{id}.service"),
        definition: [value; 32],
    }
}
pub(super) fn pins() -> Pins<'static> {
    Pins {
        view: VIEW,
        candidate: unit("candidate", 1),
        service: unit("lookup", 2),
        bus_id: [8; 16],
        owner: ":1.0".into(),
    }
}

pub(super) fn qualified(call: Call<'_>) -> Observation<Evidence> {
    assert_eq!(call.deadline_ns, 100);
    Ok(Evidence::qualified())
}
pub(super) fn reply(call: Call<'_>, drift: bool) -> Vec<u8> {
    let mut host = provider(false);
    if drift {
        host.raw = &[1072];
    }
    codec::encode_reply(call, checked(&mut host).lookups(), 5).unwrap()
}

pub(super) struct Time {
    pub(super) n: usize,
    pub(super) fault: Option<(usize, Ns)>,
    // Every reading without a fault. Rotation tests advance it.
    pub(super) base: Ns,
}
impl Clock for Time {
    fn now(&mut self) -> Observation<Ns> {
        self.n += 1;
        Ok(self
            .fault
            .filter(|(at, _)| *at == self.n)
            .map_or(self.base, |(_, value)| value))
    }
}
pub(super) struct Handle {
    pub(super) task: Task,
    original: bool,
    closed: Rc<Cell<usize>>,
}
impl Drop for Handle {
    fn drop(&mut self) {
        self.closed.set(self.closed.get() + 1)
    }
}
pub(super) struct Bus {
    pub(super) value: Managed,
    pub(super) n: usize,
    restart_at: usize,
    missing_at: usize,
}
impl Manager<Handle> for Bus {
    fn observe(&mut self, h: &Handle, _: Ns) -> Observation<Managed> {
        assert!(h.original);
        self.n += 1;
        if self.n == self.missing_at {
            return Err(Missing);
        }
        let mut v = self.value.clone();
        if self.n >= self.restart_at {
            v.invocation = [19; 16]
        }
        Ok(v)
    }
}
#[derive(Clone, Copy)]
enum Fault {
    Protection,
    Incomplete,
    Name(usize),
    Identity(usize),
    Passwd,
    Group,
    Unavailable,
}

pub(super) struct Held {
    pub(super) steps: Vec<Step>,
    fault: Option<(Step, Fault)>,
    pub(super) value: View<'static>,
    n: usize,
    change_at: usize,
    missing_at: usize,
    // The call deadline every limit and sample must carry.
    pub(super) deadline: Ns,
    // The own view (no original peer) cannot be read.
    pub(super) unavailable: bool,
}
impl Custody<Handle> for Held {
    fn limit(&mut self, until: Ns) -> Observation<()> {
        assert_eq!(until, self.deadline);
        Ok(())
    }

    fn sample(&mut self, step: Step, until: Ns) -> Observation<Sample<'_>> {
        assert_eq!(until, self.deadline);
        self.steps.push(step);
        let mut sample = Sample {
            files: self.value.files,
            protected: true,
            complete: true,
        };
        if let Some((_, fault)) = self.fault.filter(|(at, _)| *at == step) {
            match fault {
                Fault::Protection => sample.protected = false,
                Fault::Incomplete => sample.complete = false,
                Fault::Name(i) => sample.files.named[i].ino += 1,
                Fault::Identity(i) => sample.files.held[i].ino += 1,
                Fault::Passwd => sample.files.passwd = b"changed",
                Fault::Group => sample.files.group = b"changed",
                Fault::Unavailable => return Err(Missing),
            }
        }
        Ok(sample)
    }

    fn observe(&mut self, original: Option<&Handle>, _: Ns) -> Observation<View<'_>> {
        if let Some(h) = original {
            assert!(h.original)
        }
        if original.is_none() && self.unavailable {
            return Err(Missing);
        }
        self.n += 1;
        if self.n == self.missing_at {
            return Err(Missing);
        }
        if self.n == self.change_at {
            self.value.files.group = b"lost\n";
        }
        Ok(self.value)
    }
}
type Responder = Box<dyn FnOnce(&[u8]) -> Vec<u8>>;
pub(super) struct Wire {
    // Fixture role is fixed even when the observed local credentials are corrupted.
    role: Role,
    pub(super) socket: Socket,
    pub(super) task: Task,
    packet: Option<Message<Handle>>,
    tail: Option<Message<Handle>>,
    pub(super) incoming: Vec<u8>,
    pub(super) sent: Vec<u8>,
    pub(super) challenge: Digest,
    pub(super) responder: Option<Responder>,
    closes: Rc<Cell<usize>>,
    short: bool,
    fail_shutdown: bool,
    shut: bool,
    socket_reads: usize,
    swap_at: usize,
    live_reads: usize,
    exit_at: usize,
    missing_live_at: usize,
    pub(super) limits: Vec<Ns>,
}
fn eof() -> Message<Handle> {
    Message {
        kind: ReadKind::VerifiedEnd,
        bytes: 0,
        truncated: false,
        control_truncated: false,
        controls: 0,
        unexpected: false,
        credentials: None,
        sender: None,
    }
}
impl Wire {
    fn handle(&self, original: bool) -> Handle {
        Handle {
            task: self.task,
            original,
            closed: self.closes.clone(),
        }
    }
    pub(super) fn reset(&mut self) {
        self.socket.cookie += 1;
        self.sent.clear();
        self.shut = false;
        self.packet = Some(Message {
            kind: ReadKind::Packet,
            controls: 2,
            credentials: Some(self.socket.peer),
            sender: Some(self.handle(false)),
            ..eof()
        });
        self.tail = Some(eof());
    }
}
impl Kernel for Wire {
    type Socket = u64;
    type Pidfd = Handle;
    fn open(&mut self, role: Role, until: Ns) -> Observation<Connected<u64, Handle>> {
        assert!(role == self.role);
        self.limits.push(until);
        Ok(Connected {
            socket: self.socket.cookie,
            original: self.handle(true),
        })
    }
    fn socket(&mut self, s: &u64, _: Ns) -> Observation<Socket> {
        assert_eq!(*s, self.socket.cookie);
        self.socket_reads += 1;
        let mut a = self.socket;
        if self.socket_reads == self.swap_at {
            a.cookie += 1
        }
        Ok(a)
    }
    fn live(&mut self, h: &Handle, _: Ns) -> Observation<Task> {
        self.live_reads += 1;
        if self.live_reads == self.missing_live_at {
            return Err(Missing);
        }
        let mut t = h.task;
        if self.live_reads == self.exit_at {
            t.exited = true
        }
        Ok(t)
    }
    fn challenge(&mut self, _: Ns) -> Observation<Digest> {
        Ok(self.challenge)
    }
    fn send_record(&mut self, s: &u64, bytes: &[u8], until: Ns) -> Observation<usize> {
        assert_eq!(*s, self.socket.cookie);
        assert!(!self.shut && self.sent.is_empty());
        if self.role == Role::Service {
            assert!(self.tail.is_none())
        }
        self.limits.push(until);
        self.sent.extend_from_slice(bytes);
        Ok(bytes.len() - usize::from(self.short))
    }
    fn shutdown_write(&mut self, s: &u64, until: Ns) -> Observation<()> {
        assert_eq!(*s, self.socket.cookie);
        assert!(!self.shut && !self.sent.is_empty());
        self.limits.push(until);
        if self.fail_shutdown {
            return Err(Missing);
        }
        self.shut = true;
        if let Some(serve) = self.responder.take() {
            self.incoming = serve(&self.sent)
        }
        Ok(())
    }
    fn recv(&mut self, s: &u64, out: &mut [u8], until: Ns) -> Observation<Message<Handle>> {
        assert_eq!(*s, self.socket.cookie);
        if self.role == Role::Candidate {
            assert!(self.shut)
        }
        self.limits.push(until);
        if let Some(mut packet) = self.packet.take() {
            assert_eq!(
                out.len(),
                if self.role == Role::Candidate {
                    codec::MAX_REPLY
                } else {
                    codec::MAX_REQUEST
                }
            );
            packet.bytes = self.incoming.len();
            let n = out.len().min(packet.bytes);
            out[..n].copy_from_slice(&self.incoming[..n]);
            Ok(packet)
        } else {
            assert_eq!(out.len(), 1);
            self.tail.take().ok_or(Missing)
        }
    }
}
pub(super) type Lab = Runtime<'static, Wire, Bus, Held, Time>;

impl Lab {
    fn scripted_client<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<Agreement> {
        self.client_inner(site, until, qualify, Some(&mut provider(false)))
    }

    fn scripted_serve<Q: Qualification>(
        &mut self,
        horizon: Ns,
        host: &mut Script,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<()> {
        self.serve_inner(horizon, qualify, Some(host))
    }
}

pub(super) fn lab(role: Role) -> Lab {
    let p = pins();
    let (local, peer, unit, incoming) = match role {
        Role::Candidate => (CLIENT, SERVICE, p.service.clone(), reply(CALL, false)),
        Role::Service => (
            SERVICE,
            CLIENT,
            p.candidate.clone(),
            codec::encode_request(CALL, 5).unwrap(),
        ),
    };
    let pidfs = FileId {
        dev: 9,
        ino: 1 << 40,
    };
    let mut kernel = Wire {
        role,
        socket: Socket {
            cookie: 0,
            local,
            peer,
            peer_pidfs: pidfs,
            passcred: true,
            passpidfd: true,
        },
        task: Task {
            pidfs,
            pid: peer.pid,
            tgid: peer.pid,
            uids: [peer.uid; 4],
            gids: [peer.gid; 4],
            exited: false,
        },
        packet: None,
        tail: None,
        incoming,
        sent: vec![],
        challenge: CALL.challenge,
        responder: None,
        closes: Rc::new(Cell::new(0)),
        short: false,
        fail_shutdown: false,
        shut: false,
        socket_reads: 0,
        swap_at: 0,
        live_reads: 0,
        exit_at: 0,
        missing_live_at: 0,
        limits: vec![],
    };
    kernel.reset();
    let manager = Bus {
        value: Managed {
            epoch: EPOCH,
            bus_id: p.bus_id,
            owner: p.owner.clone(),
            unit,
            invocation: [5; 16],
            active: true,
            running: true,
            main: peer,
        },
        n: 0,
        restart_at: usize::MAX,
        missing_at: 0,
    };
    Runtime::fresh_boot(
        role,
        p,
        kernel,
        manager,
        Held {
            steps: Vec::new(),
            fault: None,
            value: VIEW,
            n: 0,
            change_at: 0,
            missing_at: 0,
            deadline: CALL.deadline_ns,
            unavailable: false,
        },
        Time {
            n: 0,
            fault: None,
            base: 5,
        },
    )
    .unwrap()
}
/// The production enrollment: static `arxd` is the 0:0 candidate.
pub(super) const ROOT: Credentials = Credentials {
    pid: CLIENT.pid,
    uid: 0,
    gid: 0,
};

/// The production enrollment over the lab: a root candidate, the service end
/// unchanged, and completed-record rotation (`Runtime::production`).
pub(super) fn root_lab(role: Role) -> Lab {
    let mut l = lab(role);
    l.candidate = Candidate::Root;
    l.rotation = Rotation::CompletedAfterDeadline;
    match role {
        Role::Candidate => l.kernel.socket.local = ROOT,
        Role::Service => {
            l.kernel.socket.peer = ROOT;
            l.kernel.task.uids = [0; 4];
            l.kernel.task.gids = [0; 4];
            l.manager.value.main = ROOT;
            // Rebind the packet's credentials and sender to the root peer.
            l.kernel.reset();
        }
    }
    l
}

fn run(l: &mut Lab) -> Checked<()> {
    match l.role {
        Role::Candidate => l.scripted_client(BIND, 100, qualified).map(|_| ()),
        Role::Service => l.scripted_serve(120, &mut provider(false), qualified),
    }
}
pub(super) const ROLES: [Role; 2] = [Role::Candidate, Role::Service];

const STEPS: [Step; 8] = [
    Step::Acquire,
    Step::InitialNames,
    Step::Reopen,
    Step::HeldBytes,
    Step::FreshBytes,
    Step::LastNames,
    Step::LastHeld,
    Step::LastFresh,
];

// Feed the actual request to the reciprocal runtime. Keep both runtimes,
// including their replay ledgers and draining connections, across calls.
struct Pair {
    client: Lab,
    server: Rc<RefCell<Lab>>,
}

impl Pair {
    fn new() -> Self {
        Self {
            client: lab(Role::Candidate),
            server: Rc::new(RefCell::new(lab(Role::Service))),
        }
    }

    fn exchange(&mut self, site: Site<'_>, changed: bool) -> Checked<Agreement> {
        let client = &mut self.client;
        client.kernel.reset();
        client.kernel.incoming.clear();
        client.kernel.challenge = [u8::try_from(client.challenges.len() + 1).unwrap(); 32];
        client.custody.steps.clear();
        let server = self.server.clone();
        client.kernel.responder = Some(Box::new(move |bytes| {
            let mut s = server.borrow_mut();
            s.kernel.reset();
            s.kernel.incoming = bytes.to_vec();
            let mut host = provider(changed);
            s.scripted_serve(120, &mut host, qualified).unwrap();
            let gid = if changed { 1073 } else { 1072 };
            assert_eq!(host.calls[2], LookupCall::Primary(gid));
            assert_eq!(
                host.calls[3],
                LookupCall::Membership(LOGIN.as_bytes().to_vec(), gid)
            );
            assert!(s.kernel.shut);
            assert!(s.kernel.limits.ends_with(&[120, 120, 100, 100, 100]));
            assert_eq!(s.draining.len(), s.challenges.len());
            s.kernel.sent.clone()
        }));
        client.scripted_client(site, 100, qualified)
    }
}

#[test]
fn reciprocal_exchange_real_codec_and_collectors_all_sites() {
    let mut pair = Pair::new();
    let bound = pair.exchange(BIND, false).unwrap();
    assert_eq!(
        (bound.uid, bound.primary_gid, bound.administrative),
        (1061, 1072, false)
    );
    let id = bound.uid.to_string();
    let revalidate = Site::Revalidate(LOGIN, &id, bound.primary_gid);
    let preflight = Site::Preflight(LOGIN, &id, bound.primary_gid);
    for (site, operation) in [
        (BIND, Operation::Bind),
        (revalidate, Operation::Revalidate),
        (preflight, Operation::Preflight),
    ] {
        for changed in [false, true] {
            let result = pair.exchange(site, changed);
            if changed {
                assert_eq!(result.err(), Some(Stop::Compare(Refusal::Disagreement)));
            } else {
                let a = result.unwrap();
                assert_eq!(
                    (a.uid, a.primary_gid, a.administrative),
                    (bound.uid, bound.primary_gid, false)
                );
            }
            let client = &pair.client;
            assert_eq!(client.custody.steps, STEPS);
            assert!(client.kernel.shut && client.kernel.tail.is_none());
            let sent = codec::decode_request(&client.kernel.sent, EPOCH, 5).unwrap();
            assert!(sent.operation == operation && sent.challenge == client.kernel.challenge);
            assert_eq!(
                (sent.local_uid, sent.local_gid),
                (bound.uid, bound.primary_gid)
            );
        }
    }
    assert_eq!(pair.server.borrow().challenges.len(), 7);
    assert_eq!(
        pair.exchange(Site::Preflight(LOGIN, &id, 1073), false)
            .err(),
        Some(Stop::Compare(Refusal::StoredIdsChanged))
    );
}

#[test]
fn last_evidence_fault_overrides_alternate_primary_at_every_site() {
    let bound = Pair::new().exchange(BIND, false).unwrap();
    let id = bound.uid.to_string();
    for site in [
        BIND,
        Site::Revalidate(LOGIN, &id, bound.primary_gid),
        Site::Preflight(LOGIN, &id, bound.primary_gid),
    ] {
        check_evidence_faults(site, true);
    }
}

#[test]
fn last_evidence_fault_overrides_matching_bound_answers() {
    let bound = Pair::new().exchange(BIND, false).unwrap();
    let id = bound.uid.to_string();
    for site in [
        Site::Revalidate(LOGIN, &id, bound.primary_gid),
        Site::Preflight(LOGIN, &id, bound.primary_gid),
    ] {
        check_evidence_faults(site, false);
    }
}

fn check_evidence_faults(site: Site<'_>, changed: bool) {
    let mut control = Pair::new();
    let decision = control.exchange(site, changed);
    if changed {
        assert_eq!(decision.err(), Some(Stop::Compare(Refusal::Disagreement)));
    } else {
        let matched = decision.unwrap();
        assert_eq!(
            (matched.uid, matched.primary_gid, matched.administrative),
            (1061, 1072, false)
        );
    }
    let base = &control.client;
    for fault in 0..6 {
        let mut pair = Pair::new();
        let c = &mut pair.client;
        let expected = match fault {
            0 => {
                c.kernel.exit_at = base.kernel.live_reads;
                Stop::Peer
            }
            1 => {
                c.kernel.swap_at = base.kernel.socket_reads;
                Stop::Peer
            }
            2 => {
                c.manager.restart_at = base.manager.n;
                Stop::Manager
            }
            3 => {
                c.manager.missing_at = base.manager.n;
                Stop::Missing
            }
            4 => {
                c.custody.change_at = base.custody.n;
                Stop::Custody
            }
            _ => {
                c.clock.fault = Some((base.clock.n, 100));
                Stop::Clock
            }
        };
        assert_eq!(pair.exchange(site, changed).err(), Some(expected));
        assert_eq!(pair.client.custody.steps, STEPS);
        assert_eq!(pair.server.borrow().draining.len(), 1);
    }
    for step in STEPS {
        for fault in [
            Fault::Protection,
            Fault::Incomplete,
            Fault::Identity(0),
            Fault::Identity(1),
            Fault::Name(0),
            Fault::Name(1),
            Fault::Passwd,
            Fault::Group,
            Fault::Unavailable,
        ] {
            let mut pair = Pair::new();
            pair.client.custody.fault = Some((step, fault));
            let expected = if matches!(fault, Fault::Unavailable) {
                Stop::Missing
            } else {
                Stop::Custody
            };
            assert_eq!(pair.exchange(site, changed).err(), Some(expected));
            assert_eq!(pair.client.custody.steps.last(), Some(&step));
            let early = matches!(step, Step::Acquire | Step::InitialNames);
            assert_eq!(pair.client.kernel.sent.is_empty(), early);
            assert_eq!(pair.server.borrow().draining.is_empty(), early);
        }
    }
}

#[test]
fn outage_and_stale_request_fail_before_a_reply() {
    let mut server = lab(Role::Service);
    let mut host = provider(false);
    host.fail = Some(1);
    assert_eq!(
        server.scripted_serve(120, &mut host, qualified),
        Err(Stop::Lookup(lookup::Error::Unavailable))
    );
    assert!(server.kernel.sent.is_empty());
    server.kernel.reset();
    let mut fresh = provider(false);
    assert_eq!(
        server.scripted_serve(120, &mut fresh, qualified),
        Err(Stop::Replay)
    );
    assert!(fresh.calls.is_empty() && server.kernel.sent.is_empty());
}

#[test]
fn independent_kernel_manager_and_enrollment_must_agree() {
    for role in ROLES {
        for i in 0..15 {
            let mut l = lab(role);
            let m = &mut l.manager.value;
            match i {
                0 => m.owner = ":1.5".into(),
                1 => m.bus_id = [1; 16],
                2 => m.invocation = [0; 16],
                3 => m.epoch.boot = [1; 16],
                4 => m.epoch.release = [1; 32],
                5 => m.unit.id = "wrong.service".into(),
                6 => m.unit.object.push('x'),
                7 => m.unit.definition = [2 + i; 32],
                8 => m.active = false,
                9 => m.running = false,
                10 => m.main.pid += 1,
                11 => m.main.uid += 1,
                12 => m.main.gid += 1,
                13 => m.main.pid = 0,
                _ => m.main.uid = 0,
            }
            assert_eq!(run(&mut l), Err(Stop::Manager));
            assert!(l.kernel.sent.is_empty() && l.kernel.packet.is_some());
        }
        for i in 0..18 {
            let mut l = lab(role);
            let k = &mut l.kernel;
            match i {
                0..=3 => k.task.uids[i] += 1,
                4..=7 => k.task.gids[i - 4] += 1,
                8 => k.task.tgid += 1,
                9 => k.task.pid += 1,
                10 => k.task.pidfs.dev += 1,
                11 => k.task.pidfs.ino += 1 << 32,
                12 => k.socket.passpidfd = false,
                13 => k.socket.passcred = false,
                14 => k.socket.local.uid = k.socket.peer.uid,
                15 => k.socket.peer.gid = 0,
                16 => k.socket.cookie = 0,
                _ => k.socket.local.pid = k.socket.peer.pid,
            }
            assert_eq!(run(&mut l), Err(Stop::Peer));
            assert!(l.kernel.sent.is_empty() && l.kernel.packet.is_some());
        }
    }
}

#[test]
fn a_half_closed_reply_drains_even_if_the_last_manager_check_refuses() {
    let mut baseline = root_lab(Role::Service);
    run(&mut baseline).unwrap();
    assert_eq!(baseline.completed.len(), 1);
    for check in [baseline.manager.n - 1, baseline.manager.n] {
        let mut server = root_lab(Role::Service);
        server.manager.missing_at = check;
        assert_eq!(run(&mut server), Err(Stop::Missing));
        assert!(server.kernel.shut);
        assert_eq!(server.draining.len(), 1);
        assert_eq!(server.draining[0].0, CALL.deadline_ns);
        assert_eq!(server.draining[0].1.socket, server.kernel.socket.cookie);
        assert!(server.completed.is_empty());
        assert!(server.cookies.contains(&server.kernel.socket.cookie));
        assert!(server.challenges.contains(&CALL.challenge));
        server.kernel.reset();
        assert_eq!(run(&mut server), Err(Stop::Replay));
    }
    let mut server = root_lab(Role::Service);
    server.kernel.fail_shutdown = true;
    assert_eq!(run(&mut server), Err(Stop::Missing));
    assert!(server.draining.is_empty() && server.completed.is_empty());
}

#[test]
fn only_peer_refusals_drain_a_half_closed_reply_until_the_deadline() {
    let mut baseline = root_lab(Role::Service);
    run(&mut baseline).unwrap();

    for fault in 0..6 {
        let mut server = root_lab(Role::Service);
        let (expected, drains) = match fault {
            0 => {
                server.kernel.exit_at = baseline.kernel.live_reads;
                (Stop::Peer, true)
            }
            1 => {
                server.kernel.missing_live_at = baseline.kernel.live_reads - 1;
                (Stop::Missing, true)
            }
            2 => {
                server.manager.restart_at = baseline.manager.n;
                (Stop::Manager, true)
            }
            3 => {
                server.custody.change_at = baseline.custody.n;
                (Stop::Custody, false)
            }
            4 => {
                server.custody.missing_at = baseline.custody.n;
                (Stop::Missing, false)
            }
            _ => {
                server.clock.fault = Some((baseline.clock.n, CALL.deadline_ns));
                (Stop::Clock, false)
            }
        };
        assert_eq!(run(&mut server), Err(expected));
        assert!(server.kernel.shut);
        assert!(server.completed.is_empty());
        assert!(server.challenges.contains(&CALL.challenge));
        assert!(server.cookies.contains(&server.kernel.socket.cookie));
        assert_eq!(server.draining.len(), usize::from(drains));
        if drains {
            assert_eq!(server.draining[0].0, CALL.deadline_ns);
            assert_eq!(server.draining[0].1.socket, server.kernel.socket.cookie);
            server.clock.base = CALL.deadline_ns - 1;
            server.kernel.reset();
            assert_eq!(run(&mut server), Err(Stop::Replay));
            assert_eq!(server.draining.len(), 1);
            server.clock.base = CALL.deadline_ns;
            server.kernel.reset();
            assert_eq!(run(&mut server), Err(Stop::Codec(codec::Error::Expired)));
            assert!(server.draining.is_empty());
            assert!(server.challenges.contains(&CALL.challenge));
        }
    }
}

#[test]
fn every_bracket_including_lookup_and_final_rejects_restart_exit_or_disconnect() {
    for role in ROLES {
        let mut base = lab(role);
        run(&mut base).unwrap();
        assert!(base.manager.n >= 12 && base.manager.n.is_multiple_of(2));
        for i in 1..=base.manager.n {
            let mut l = lab(role);
            if i > 1 {
                l.manager.restart_at = i;
                assert_eq!(run(&mut l), Err(Stop::Manager));
            }
            let mut l = lab(role);
            l.manager.missing_at = i;
            assert_eq!(run(&mut l), Err(Stop::Missing));
        }
        for i in 1..=base.kernel.live_reads {
            let mut l = lab(role);
            l.kernel.exit_at = i;
            assert_eq!(run(&mut l), Err(Stop::Peer));
        }
        for i in 2..=base.kernel.socket_reads {
            let mut l = lab(role);
            l.kernel.swap_at = i;
            assert_eq!(run(&mut l), Err(Stop::Peer));
        }
    }
}

#[test]
fn sender_controls_and_even_empty_records_are_checked_in_both_directions() {
    for role in ROLES {
        for i in 0..15 {
            let mut l = lab(role);
            let k = &mut l.kernel;
            let msg = k.packet.as_mut().unwrap();
            match i {
                0 => msg.controls = 1,
                1 => msg.controls = 3,
                2 => msg.credentials = None,
                3 => msg.sender = None,
                4 => msg.control_truncated = true,
                5 => msg.truncated = true,
                6 => msg.unexpected = true,
                7 => msg.kind = ReadKind::Ambiguous,
                8 => msg.kind = ReadKind::VerifiedEnd,
                9 => k.incoming.clear(),
                10 => k.incoming = vec![1; codec::MAX_REPLY + 1],
                11 => msg.credentials.as_mut().unwrap().pid += 1,
                12 => msg.sender.as_mut().unwrap().task.pidfs.ino += 1 << 32,
                13 => msg.sender.as_mut().unwrap().task.gids[3] += 1,
                _ => msg.sender.as_mut().unwrap().task.exited = true,
            }
            assert_eq!(
                run(&mut l),
                Err(if i < 11 { Stop::Frame } else { Stop::Peer })
            );
            assert_eq!(l.kernel.closes.get(), 2);
        }
        for i in 0..10 {
            let mut l = lab(role);
            let h = l.kernel.handle(false);
            let tail = l.kernel.tail.as_mut().unwrap();
            match i {
                0 => tail.kind = ReadKind::Packet,
                1 => tail.kind = ReadKind::Ambiguous,
                2 => tail.bytes = 1,
                3 => tail.controls = 1,
                4 => tail.credentials = Some(CLIENT),
                5 => tail.sender = Some(h),
                6 => tail.unexpected = true,
                7 => tail.truncated = true,
                8 => tail.control_truncated = true,
                _ => {
                    tail.kind = ReadKind::Packet;
                    tail.controls = 2;
                    tail.sender = Some(h);
                    tail.credentials = Some(SERVICE)
                }
            }
            assert_eq!(run(&mut l), Err(Stop::Frame));
            if role == Role::Service {
                assert!(l.kernel.sent.is_empty())
            }
        }
        let mut l = lab(role);
        l.kernel.tail = None;
        assert_eq!(run(&mut l), Err(Stop::Missing));
        let mut l = lab(role);
        l.kernel.short = true;
        assert_eq!(run(&mut l), Err(Stop::Frame));
        assert!(!l.kernel.shut);
        let mut l = lab(role);
        l.kernel.fail_shutdown = true;
        assert_eq!(run(&mut l), Err(Stop::Missing));
        let mut l = lab(role);
        l.kernel.incoming.push(0);
        assert_eq!(run(&mut l), Err(Stop::Codec(codec::Error::Malformed)));
    }
}

#[test]
fn client_correlates_full_original_and_service_only_uses_authenticated_request() {
    for call in [
        Call {
            operation: Operation::Preflight,
            ..CALL
        },
        Call {
            login: "other",
            ..CALL
        },
        Call {
            challenge: [5; 32],
            ..CALL
        },
        Call {
            deadline_ns: 101,
            ..CALL
        },
        Call {
            epoch: Epoch {
                release: [5; 32],
                ..EPOCH
            },
            ..CALL
        },
        Call {
            epoch: Epoch {
                boot: [6; 16],
                ..EPOCH
            },
            ..CALL
        },
        Call {
            local_uid: 1090,
            ..CALL
        },
        Call {
            local_gid: 1090,
            ..CALL
        },
    ] {
        let mut c = lab(Role::Candidate);
        c.kernel.incoming = reply(call, false);
        assert_eq!(run(&mut c), Err(Stop::Codec(codec::Error::Context)));
    }
    let mut s = lab(Role::Service);
    let received = Call {
        operation: Operation::Preflight,
        challenge: [23; 32],
        local_gid: 1074,
        ..CALL
    };
    s.kernel.incoming = codec::encode_request(received, 5).unwrap();
    run(&mut s).unwrap();
    assert!(s.kernel.sent == reply(received, false));
    let mut s = lab(Role::Service);
    s.kernel.incoming = codec::encode_request(
        Call {
            epoch: Epoch {
                boot: [2; 16],
                ..EPOCH
            },
            ..CALL
        },
        5,
    )
    .unwrap();
    assert_eq!(run(&mut s), Err(Stop::Codec(codec::Error::Context)));
    assert!(s.kernel.sent.is_empty());
}

#[test]
fn replay_state_survives_failure_and_does_not_evict() {
    for role in ROLES {
        for aborted in [false, true] {
            let mut l = lab(role);
            if aborted {
                l.kernel.tail = None
            }
            assert_eq!(run(&mut l).is_err(), aborted);
            l.kernel.reset();
            assert_eq!(run(&mut l), Err(Stop::Replay));
            assert!(l.kernel.sent.is_empty());
        }
        let mut l = lab(role);
        run(&mut l).unwrap();
        l.kernel.reset();
        l.kernel.socket.cookie -= 1;
        l.kernel.challenge = [19; 32];
        assert_eq!(run(&mut l), Err(Stop::Peer));
        let mut l = lab(role);
        l.cookies.extend(1..=CAP as u64);
        assert_eq!(run(&mut l), Err(Stop::Capacity));
    }
    let mut c = lab(Role::Candidate);
    c.kernel.challenge = [0; 32];
    assert_eq!(run(&mut c), Err(Stop::Replay));
    let mut s = lab(Role::Service);
    run(&mut s).unwrap();
    s.kernel.reset();
    s.kernel.incoming = codec::encode_request(
        Call {
            local_uid: 1090,
            ..CALL
        },
        5,
    )
    .unwrap();
    assert_eq!(run(&mut s), Err(Stop::Replay));
    let mut c = lab(Role::Candidate);
    run(&mut c).unwrap();
    c.kernel.reset();
    c.kernel.challenge = [31; 32];
    assert_eq!(run(&mut c), Err(Stop::Codec(codec::Error::Context)));
}

// Refusals that each land after burn() has recorded the challenge.
const ABORTS: usize = 6;

pub(super) fn digest(i: usize) -> Digest {
    let mut d = [0xa5; 32];
    d[..8].copy_from_slice(&u64::try_from(i).unwrap().to_le_bytes());
    d
}

fn abort_stop(role: Role, kind: usize) -> Stop {
    match (role, kind) {
        (Role::Candidate, 0) | (Role::Service, 1) => Stop::Lookup(lookup::Error::Unverified),
        (Role::Candidate, 1) | (Role::Service, 2) => Stop::Lookup(lookup::Error::Unavailable),
        (Role::Candidate, 2) | (Role::Service, 3) => Stop::Peer,
        (Role::Candidate, 3) | (Role::Service, 4) => Stop::Manager,
        (Role::Candidate, 4) | (Role::Service, 0 | 5) => Stop::Missing,
        _ => Stop::Custody,
    }
}

// One lookup carrying `challenge`, optionally with abort `kind` armed.
// Returns the host script so callers can check whether dispatch was reached.
fn attempt(l: &mut Lab, challenge: Digest, abort: Option<usize>) -> (Checked<()>, Script) {
    let call = Call { challenge, ..CALL };
    l.kernel.reset();
    l.kernel.challenge = challenge;
    l.kernel.incoming = match l.role {
        Role::Candidate => reply(call, false),
        Role::Service => codec::encode_request(call, 5).unwrap(),
    };
    let mut host = provider(false);
    let mut evidence = Ok(Evidence::qualified());
    match (l.role, abort) {
        (_, None) => {}
        (Role::Candidate, Some(0)) | (Role::Service, Some(1)) => evidence = Ok(Evidence::expired()),
        (Role::Candidate, Some(1)) | (Role::Service, Some(2)) => host.fail = Some(1),
        // The candidate's first live read and manager pair follow burn().
        (Role::Candidate, Some(2)) => l.kernel.exit_at = l.kernel.live_reads + 1,
        (Role::Candidate, Some(3)) => l.manager.restart_at = l.manager.n + 2,
        (Role::Candidate, Some(4)) | (Role::Service, Some(5)) => l.kernel.tail = None,
        (Role::Candidate, Some(_)) => l.custody.fault = Some((Step::Reopen, Fault::Protection)),
        (Role::Service, Some(0)) => evidence = Err(Missing),
        // The service's begin and packet use seven live reads and six manager
        // observations before burn(). The next ones belong to end().
        (Role::Service, Some(3)) => l.kernel.exit_at = l.kernel.live_reads + 8,
        (Role::Service, Some(_)) => l.manager.restart_at = l.manager.n + 8,
    }
    let qualify = move |c: Call<'_>| {
        assert!(c.challenge == challenge && c.deadline_ns == CALL.deadline_ns);
        evidence
    };
    let result = match l.role {
        Role::Candidate => l
            .client_inner(BIND, 100, qualify, Some(&mut host))
            .map(|_| ()),
        Role::Service => l.scripted_serve(120, &mut host, qualify),
    };
    l.kernel.exit_at = 0;
    l.manager.restart_at = usize::MAX;
    l.custody.fault = None;
    (result, host)
}

fn record_aborted(l: &mut Lab, index: usize) {
    let challenge = digest(index);
    let kind = index % ABORTS;
    let before = l.challenges.len();
    let (result, _) = attempt(l, challenge, Some(kind));
    assert_eq!(result, Err(abort_stop(l.role, kind)), "abort {kind}");
    assert!(
        l.challenges.contains(&challenge),
        "abort {kind} left no record"
    );
    assert_eq!(l.challenges.len(), before + 1);
}

#[test]
fn aborted_lookups_keep_challenges_and_capacity_refuses_without_eviction() {
    for role in ROLES {
        let mut l = lab(role);
        for index in 0..ABORTS {
            record_aborted(&mut l, index);
        }
        let recorded = l.challenges.clone();
        for index in 0..ABORTS {
            let (result, host) = attempt(&mut l, digest(index), None);
            assert_eq!(result, Err(Stop::Replay));
            assert!(host.calls.is_empty() && l.kernel.sent.is_empty());
            assert_eq!(l.challenges, recorded);
        }

        for index in ABORTS..CAP {
            // Each service burn() follows a fresh cookie under the same CAP,
            // so lookups alone would reach the cookie limit first. Record
            // earlier challenges directly and fill the last slots by abort.
            if role == Role::Service && index < CAP - ABORTS {
                assert!(l.challenges.insert(digest(index)));
            } else {
                record_aborted(&mut l, index);
            }
        }
        assert_eq!(l.challenges.len(), CAP);
        assert!(recorded.is_subset(&l.challenges));
        // Attribute the refusal below to the challenge ledger alone.
        assert!(l.cookies.len() < CAP);
        assert!(l.draining.is_empty());

        let kept = l.challenges.clone();
        for challenge in std::iter::once(digest(CAP)).chain(recorded.iter().copied()) {
            let (result, host) = attempt(&mut l, challenge, None);
            assert_eq!(result, Err(Stop::Capacity));
            assert!(host.calls.is_empty() && l.kernel.sent.is_empty());
            assert!(l.draining.is_empty());
            assert_eq!(l.challenges, kept);
        }
        assert!(!l.challenges.contains(&digest(CAP)));
    }
}

#[test]
fn expiration_and_rollback_at_each_sample_and_no_deferred_extension() {
    for role in ROLES {
        let mut base = lab(role);
        run(&mut base).unwrap();
        for i in 1..=base.clock.n {
            for value in [4, 120] {
                if i == 1 && value == 4 {
                    continue;
                }
                let mut l = lab(role);
                l.clock.fault = Some((i, value));
                assert_eq!(run(&mut l), Err(Stop::Clock));
            }
        }
        let mut l = lab(role);
        l.clock.fault = Some((base.clock.n, 100));
        assert_eq!(run(&mut l), Err(Stop::Clock));
    }
    let mut s = lab(Role::Service);
    s.kernel.incoming = codec::encode_request(
        Call {
            deadline_ns: 121,
            ..CALL
        },
        5,
    )
    .unwrap();
    assert_eq!(run(&mut s), Err(Stop::Clock));
    assert!(s.kernel.sent.is_empty());
    let mut s = lab(Role::Service);
    s.kernel.incoming = codec::encode_request(
        Call {
            deadline_ns: 5,
            ..CALL
        },
        1,
    )
    .unwrap();
    assert_eq!(run(&mut s), Err(Stop::Codec(codec::Error::Expired)));
}

#[test]
fn custody_qualification_and_final_evidence_gate_comparison_credit() {
    for role in ROLES {
        for i in 0..8 {
            let mut l = lab(role);
            let v = &mut l.custody.value;
            match i {
                0 => v.files.held[0].ino += 1,
                1 => v.files.named[1].dev += 1,
                2 => v.files.passwd = b"changed",
                3 => v.files.group = b"changed",
                4 => v.policy = [1; 32],
                5 => v.candidate_launch = [1; 32],
                6 => v.service_launch = [1; 32],
                _ => v.epoch.release = [1; 32],
            }
            assert_eq!(run(&mut l), Err(Stop::Custody));
        }
        let mut l = lab(role);
        let deny = |_: Call<'_>| Ok(Evidence::expired());
        let result = match role {
            Role::Candidate => l.scripted_client(BIND, 100, deny).map(|_| ()),
            Role::Service => l.scripted_serve(120, &mut provider(false), deny),
        };
        assert_eq!(result, Err(Stop::Lookup(lookup::Error::Unverified)));
        assert!(l.kernel.sent.is_empty());
    }
    for site in [BIND, Site::Preflight("fixture", "1061", 1072)] {
        let call = Call {
            operation: site.parts().0,
            ..CALL
        };
        let mut l = lab(Role::Candidate);
        l.kernel.incoming = reply(call, true);
        assert_eq!(
            l.scripted_client(site, 100, qualified).err(),
            Some(Stop::Compare(Refusal::Disagreement))
        );
        let mut lost = lab(Role::Candidate);
        lost.kernel.incoming = reply(call, true);
        lost.custody.change_at = l.custody.n;
        assert_eq!(
            lost.scripted_client(site, 100, qualified).err(),
            Some(Stop::Custody)
        );
        let mut restart = lab(Role::Candidate);
        restart.kernel.incoming = reply(call, true);
        restart.manager.restart_at = l.manager.n;
        assert_eq!(
            restart.scripted_client(site, 100, qualified).err(),
            Some(Stop::Manager)
        );
    }
    let mut c = lab(Role::Candidate);
    let site = Site::Revalidate("fixture", "01061", 1072);
    c.kernel.incoming = reply(
        Call {
            operation: Operation::Revalidate,
            ..CALL
        },
        false,
    );
    assert_eq!(
        c.scripted_client(site, 100, qualified).err(),
        Some(Stop::Compare(Refusal::StoredIdsChanged))
    );
}

#[test]
fn invalid_pins_wrong_role_and_missing_qualification_never_authorize() {
    let mut p = pins();
    p.view.policy = [0; 32];
    assert!(!p.valid());
    let mut p = pins();
    p.candidate = p.service.clone();
    assert!(!p.valid());
    let mut c = lab(Role::Candidate);
    assert_eq!(
        c.scripted_serve(120, &mut provider(false), qualified),
        Err(Stop::Enrollment)
    );
    let mut s = lab(Role::Service);
    assert_eq!(
        s.scripted_client(BIND, 100, qualified).err(),
        Some(Stop::Enrollment)
    );
    assert_eq!(
        s.scripted_serve(120, &mut provider(false), |_| Err::<Evidence, _>(Missing)),
        Err(Stop::Missing)
    );
    assert!(s.kernel.sent.is_empty());
}

// Exercise the fixed entry points with a first-check refusal only. Neither
// role may reach libc, send a packet or obtain comparison credit.
#[cfg(target_os = "linux")]
#[test]
fn fixed_roles_refuse_expired_qualification_before_dispatch() {
    let deny = |call: Call<'_>| {
        assert!(call == CALL);
        Ok(Evidence::expired())
    };
    let mut client = lab(Role::Candidate);
    assert_eq!(
        client.client(BIND, 100, deny).err(),
        Some(Stop::Lookup(lookup::Error::Unverified))
    );
    assert!(client.kernel.sent.is_empty() && client.challenges.contains(&CALL.challenge));
    assert_eq!(client.custody.steps, [Step::Acquire, Step::InitialNames]);

    let mut service = lab(Role::Service);
    assert_eq!(
        service.serve(120, deny),
        Err(Stop::Lookup(lookup::Error::Unverified))
    );
    assert!(service.kernel.sent.is_empty() && service.draining.is_empty());
    assert!(service.challenges.contains(&CALL.challenge));
    service.kernel.reset();
    assert_eq!(service.serve(120, deny), Err(Stop::Replay));
}

#[test]
fn reciprocal_exchange_with_an_enrolled_root_candidate_and_non_root_service() {
    let mut pair = Pair::new();
    pair.client = root_lab(Role::Candidate);
    *pair.server.borrow_mut() = root_lab(Role::Service);
    for site in [BIND, BIND] {
        let agreed = pair.exchange(site, false).unwrap();
        assert_eq!((agreed.uid, agreed.primary_gid), (1061, 1072));
    }
    let server = pair.server.borrow();
    assert!(server.kernel.socket.local == SERVICE);
    assert_eq!(server.challenges.len(), 2);
    assert_eq!(pair.client.challenges, server.challenges);
}

// One legitimate lookup at clock `base` with its own deadline and challenge.
fn timed(l: &mut Lab, index: usize, base: Ns, deadline: Ns) -> Checked<()> {
    timed_with(l, digest(index), base, deadline)
}

fn timed_with(l: &mut Lab, challenge: Digest, base: Ns, deadline: Ns) -> Checked<()> {
    let call = Call {
        challenge,
        deadline_ns: deadline,
        ..CALL
    };
    l.clock.base = base;
    l.custody.deadline = deadline;
    l.kernel.reset();
    l.kernel.challenge = challenge;
    l.kernel.incoming = match l.role {
        Role::Candidate => reply(call, false),
        Role::Service => codec::encode_request(call, 5).unwrap(),
    };
    let qualify = move |c: Call<'_>| {
        assert!(c.challenge == challenge && c.deadline_ns == deadline);
        Ok(Evidence::qualified())
    };
    let mut host = provider(false);
    match l.role {
        Role::Candidate => l
            .client_inner(BIND, deadline, qualify, Some(&mut host))
            .map(|_| ()),
        // Cover a deadline already in the past, so the decoder sees it.
        Role::Service => l.serve_inner(deadline.max(base) + 20, qualify, Some(&mut host)),
    }
}

const STEP: Ns = 1_000;

#[test]
fn three_hundred_sequential_lookups_rotate_completed_records_in_bounded_memory() {
    for role in ROLES {
        let mut l = root_lab(role);
        for index in 0..300 {
            let base = 5 + STEP * index as Ns;
            assert_eq!(timed(&mut l, index, base, base + 95), Ok(()), "{index}");
            assert!(l.challenges.len() <= CAP && l.cookies.len() <= CAP);
            assert!(l.completed.len() <= CAP && l.draining.len() <= 1);
            assert!(l.challenges.contains(&digest(index)));
            // Exactly one paired record leaves per lookup once full.
            let held = (index + 1).min(CAP);
            assert_eq!(
                (l.challenges.len(), l.cookies.len()),
                (held, held),
                "{index}"
            );
            assert_eq!(l.completed.len(), held, "{index}");
        }
        // The oldest completed records left first, the newest stayed.
        assert_eq!(l.challenges.len(), CAP);
        assert_eq!(l.cookies.len(), CAP);
        assert!((0..300 - CAP).all(|i| !l.challenges.contains(&digest(i))));
        assert!((300 - CAP..300).all(|i| l.challenges.contains(&digest(i))));
        assert_eq!(l.floor, 5 + STEP * (300 - CAP - 1) as Ns + 95);
    }
}

// Owner gate 1: the Proof 2 constructor never evicts any record, even a
// completed one whose deadline passed long ago.
#[test]
fn proof_two_never_evicts_even_expired_completed_records() {
    for role in ROLES {
        let mut l = lab(role);
        assert_eq!(l.rotation, Rotation::Never);
        for index in 0..CAP {
            let base = 5 + STEP * index as Ns;
            assert_eq!(timed(&mut l, index, base, base + 95), Ok(()), "{index}");
        }
        assert_eq!((l.challenges.len(), l.cookies.len()), (CAP, CAP));
        assert!(l.completed.is_empty() && l.exhausted());
        let frozen = (l.challenges.clone(), l.cookies.clone());
        let opened = l.kernel.limits.len();
        // Every held deadline has passed by a wide margin.
        let far = 5 + STEP * 10 * CAP as Ns;
        for index in CAP..CAP + 3 {
            assert_eq!(timed(&mut l, index, far, far + 95), Err(Stop::Capacity));
            assert_eq!((l.challenges.clone(), l.cookies.clone()), frozen);
            assert!(l.kernel.sent.is_empty());
        }
        // Nothing was evicted, rotated, accepted or raised.
        assert!(l.completed.is_empty() && l.exhausted());
        assert_eq!(l.floor, 0);
        assert_eq!(l.kernel.limits.len(), opened);
        assert!((0..CAP).all(|i| l.challenges.contains(&digest(i))));
    }
}

#[test]
fn replay_is_refused_for_active_recent_and_evicted_calls() {
    for role in ROLES {
        let mut l = root_lab(role);
        for index in 0..300 {
            let base = 5 + STEP * index as Ns;
            timed(&mut l, index, base, base + 95).unwrap();
        }
        let last = 5 + STEP * 299;
        // Active: the last call is still inside its deadline (and draining).
        let before = (l.challenges.clone(), l.cookies.clone());
        assert_eq!(timed(&mut l, 299, last + 1, last + 95), Err(Stop::Replay));
        assert!(l.kernel.sent.is_empty());
        // Recent completed: a held record past its deadline, in a new call.
        let later = last + STEP;
        assert_eq!(timed(&mut l, 290, later, later + 95), Err(Stop::Replay));
        assert!(l.kernel.sent.is_empty());
        // Evicted: re-presenting the original call refuses on its own
        // deadline. Both frames bind the full call, so it is never accepted.
        let evicted = 5 + 95;
        let refused = timed(&mut l, 0, later + 1, evicted);
        match role {
            Role::Candidate => assert_eq!(refused, Err(Stop::Clock)),
            Role::Service => assert_eq!(refused, Err(Stop::Codec(codec::Error::Expired))),
        }
        assert!(l.kernel.sent.is_empty());
        assert!(!l.challenges.contains(&digest(0)));
        // Refused attempts may rotate expired records out, never add one.
        assert!(l.challenges.is_subset(&before.0) && l.cookies.len() <= before.1.len() + 1);
        // At or below the newest evicted deadline nothing is accepted.
        assert_eq!(l.burn(digest(5000), l.floor), Err(Stop::Replay));
        assert!(!l.challenges.contains(&digest(5000)));
    }
}

#[test]
fn rotation_never_evicts_aborted_or_unexpired_records() {
    const FAR: Ns = 1_000_000_000;
    for role in ROLES {
        let mut l = root_lab(role);
        // Aborted attempts first, then unexpired completed ones to the cap.
        for index in 0..ABORTS {
            record_aborted(&mut l, index);
        }
        let aborted = l.challenges.clone();
        let mut index = ABORTS;
        while !l.full() {
            timed(&mut l, index, 6_005, FAR).unwrap();
            index += 1;
        }
        // Full and nothing has expired: transient refusal, no eviction.
        let frozen = (l.challenges.clone(), l.cookies.clone());
        assert_eq!(timed(&mut l, index, 6_005, FAR), Err(Stop::Capacity));
        assert_eq!((l.challenges.clone(), l.cookies.clone()), frozen);
        assert!(!l.exhausted());
        index += 1;
        // After the deadlines pass, rotation runs for the whole activation
        // and keeps every aborted record.
        for _ in 0..2 * CAP {
            let base = FAR + STEP * index as Ns;
            timed(&mut l, index, base, base + 95).unwrap();
            assert!(aborted.is_subset(&l.challenges));
            index += 1;
        }
        for challenge in &aborted {
            let base = FAR + STEP * index as Ns;
            assert_eq!(
                timed_with(&mut l, *challenge, base, base + 95),
                Err(Stop::Replay)
            );
            index += 1;
        }
    }
}

#[test]
fn a_ledger_held_only_by_aborted_attempts_is_exhausted() {
    for role in ROLES {
        let mut l = lab(role);
        assert!(!l.exhausted());
        l.challenges.extend((0..CAP).map(digest));
        assert!(l.exhausted());
        let mut l = lab(role);
        l.cookies.extend(1..=CAP as u64);
        assert!(l.exhausted());
        // Under rotation one completed record, even unexpired, keeps
        // capacity transient.
        let mut l = root_lab(role);
        run(&mut l).unwrap();
        l.cookies.extend(1000..1000 + CAP as u64);
        assert!(l.full() && !l.exhausted());
        l.kernel.reset();
        l.kernel.challenge = [19; 32];
        assert_eq!(run(&mut l), Err(Stop::Capacity));
        // Proof 2 never rotates, so the same ledger is exhausted.
        let mut l = lab(role);
        run(&mut l).unwrap();
        l.cookies.extend(1000..1000 + CAP as u64);
        assert!(l.full() && l.exhausted());
    }
}
