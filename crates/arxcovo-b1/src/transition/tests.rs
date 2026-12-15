use super::*;
use crate::protocol::{Activation, B1Attest, launch_closure};

const PARENT: u32 = 50;
const CHILD: u32 = 100;
const OWNER: (u32, u32) = (1000, 1001);
const TICKS: u64 = 4242;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tamper {
    Echo,
    ZeroLaunch,
    LaunchIsInvocation,
    RootOwner,
    SentinelOwner,
    WrongSupervisor,
    WrongChild,
    WrongClosure,
    AttestFds,
    AttestSender,
    AttestUser,
    GoTranscript,
    GoLaunch,
    GoTicks,
    GoSender,
    PeerNotParent,
    PeerNotRoot,
    Expired,
    ExpiredBeforeGo,
}

struct Fake {
    calls: Vec<&'static str>,
    fail: Option<&'static str>,
    tamper: Option<Tamper>,
    creds: Credentials,
    securebits: u32,
    nonce: Nonce,
    transcript: Transcript,
    sent: Vec<(Kind, usize)>,
    /// Kernel effects a broken implementation might skip.
    skip: Option<&'static str>,
}

fn start() -> Credentials {
    Credentials {
        threads: 1,
        uid: Some(0),
        gid: Some(0),
        groups_empty: false,
        no_new_privs: true,
        filtered: true,
        caps: (B1_START, B1_START, 0, B1_START, 0),
    }
}

fn activation() -> Activation {
    let (b1, arxd) = ([0xb1; 32], [0xad; 32]);
    Activation {
        launch_id: [0x1d; 16],
        invocation: [0x1a; 16],
        boot: [0xb0; 16],
        installation: [0x15; 16],
        release: [0x5e; 32],
        unit_definition: [0x0d; 32],
        arxd,
        b1,
        closure: launch_closure(&b1, &arxd),
        owner: OWNER,
        supervisor_pid: PARENT,
        child_pid: CHILD,
        clock: crate::protocol::CLOCK_MONOTONIC,
        supervisor_start: 77,
        deadline_ms: 9_000,
        supervisor_image: (3, 33),
        namespaces: [(4, 40), (4, 41), (4, 42), (4, 43)],
        leaf: (5, 6, 60),
    }
}

impl Fake {
    fn new() -> Self {
        Self {
            calls: Vec::new(),
            fail: None,
            tamper: None,
            creds: start(),
            securebits: 0,
            nonce: [0; 32],
            transcript: Transcript::stage_one(),
            sent: Vec::new(),
            skip: None,
        }
    }

    fn call(&mut self, name: &'static str) -> bool {
        self.calls.push(name);
        self.fail != Some(name)
    }

    fn effect(&self, name: &str) -> bool {
        self.skip != Some(name)
    }

    fn tampered(&self, t: Tamper) -> bool {
        self.tamper == Some(t)
    }
}

impl Kernel for Fake {
    type Fd = u8;

    fn vector_exact(&self) -> bool {
        self.fail != Some("vector")
    }
    fn credentials(&mut self) -> Option<Credentials> {
        self.call("credentials").then_some(self.creds)
    }
    fn securebits(&mut self) -> Option<u32> {
        self.call("securebits").then_some(self.securebits)
    }
    fn pid(&mut self) -> u32 {
        CHILD
    }
    fn start_ticks(&mut self) -> Option<u64> {
        self.call("start_ticks").then_some(TICKS)
    }
    fn monotonic_ms(&mut self) -> Option<u64> {
        let late = self.tampered(Tamper::ExpiredBeforeGo) && self.calls.contains(&"receive_go");
        Some(if self.tampered(Tamper::Expired) || late {
            9_000
        } else {
            1_000
        })
    }
    fn nonce(&mut self) -> Option<Nonce> {
        self.call("nonce").then_some([0x77; 32])
    }
    fn drop_chown(&mut self) -> bool {
        if !self.call("drop_chown") {
            return false;
        }
        if self.effect("drop_chown") {
            self.creds.caps = (B1_REGISTERING, B1_REGISTERING, 0, B1_REGISTERING, 0);
        }
        true
    }
    fn connect(&mut self) -> Option<Peer> {
        if !self.call("connect") {
            return None;
        }
        let pid = if self.tampered(Tamper::PeerNotParent) {
            7
        } else {
            PARENT
        };
        let uid = u32::from(self.tampered(Tamper::PeerNotRoot));
        Some(Peer {
            pid,
            uid,
            parent: PARENT,
        })
    }
    fn send(&mut self, record: &[u8], fds: &[&u8]) -> bool {
        let kind = Kind::ALL[usize::from(record[5]) - 1];
        if !self.call(if kind == Kind::B1Hello {
            "send_hello"
        } else {
            "send_attest"
        }) {
            return false;
        }
        match kind {
            Kind::B1Hello => self.nonce = B1Hello::decode(record).unwrap().nonce,
            Kind::B1Attest => {
                let attest = B1Attest::decode(record).unwrap();
                assert_eq!(attest.transcript, self.transcript.digest());
            }
            _ => panic!("B1 sent {kind:?}"),
        }
        self.transcript.absorb(record);
        self.sent.push((kind, fds.len()));
        true
    }
    fn receive(&mut self, kind: Kind) -> Option<Received<u8>> {
        if !self.call(if kind == Kind::Go {
            "receive_go"
        } else {
            "receive_attest"
        }) {
            return None;
        }
        let (mut uid, mut pid) = (0, PARENT);
        let (bytes, fds) = if kind == Kind::SupervisorAttest {
            let mut a = activation();
            match self.tamper {
                Some(Tamper::ZeroLaunch) => a.launch_id = [0; 16],
                Some(Tamper::LaunchIsInvocation) => a.launch_id = a.invocation,
                Some(Tamper::RootOwner) => a.owner.0 = 0,
                Some(Tamper::SentinelOwner) => a.owner.1 = u32::MAX,
                Some(Tamper::WrongSupervisor) => a.supervisor_pid = 51,
                Some(Tamper::WrongChild) => a.child_pid = 101,
                Some(Tamper::WrongClosure) => a.closure[0] ^= 1,
                Some(Tamper::AttestSender) => pid = 51,
                Some(Tamper::AttestUser) => uid = OWNER.0,
                _ => {}
            }
            let echo = if self.tampered(Tamper::Echo) {
                [1; 32]
            } else {
                self.nonce
            };
            let record = SupervisorAttest {
                echo,
                challenge: [0xc5; 32],
                activation: a,
            }
            .encode();
            self.transcript.absorb(&record);
            let fds = if self.tampered(Tamper::AttestFds) {
                4
            } else {
                5
            };
            (record, vec![0; fds])
        } else {
            let mut go = Go {
                transcript: self.transcript.digest(),
                launch_id: activation().launch_id,
                child_start: TICKS,
            };
            match self.tamper {
                Some(Tamper::GoTranscript) => go.transcript[0] ^= 1,
                Some(Tamper::GoLaunch) => go.launch_id[0] ^= 1,
                Some(Tamper::GoTicks) => go.child_start += 1,
                Some(Tamper::GoSender) => pid = CHILD,
                _ => {}
            }
            (go.encode(), Vec::new())
        };
        Some(Received {
            bytes,
            pid,
            uid,
            gid: 0,
            fds,
        })
    }
    fn verify_supervisor(&mut self, attest: &SupervisorAttest, fds: &[u8]) -> bool {
        assert_eq!((attest.activation, fds.len()), (activation(), 5));
        self.call("verify_supervisor")
    }
    fn manager_attests(&mut self, a: &Activation) -> bool {
        assert_eq!(*a, activation());
        // Still root with only CAP_CHOWN gone: the manager is asked before any drop.
        assert_eq!(self.creds.uid, Some(0));
        assert_eq!(self.creds.caps.3, B1_REGISTERING);
        self.call("manager_attests")
    }
    fn own_evidence(&mut self) -> Option<[u8; 5]> {
        self.call("own_evidence").then_some([1, 2, 3, 4, 5])
    }
    fn open_arxd(&mut self, expected: &Digest) -> Option<u8> {
        assert_eq!(*expected, activation().arxd);
        self.call("open_arxd").then_some(9)
    }
    fn arxd_still_named(&mut self, held: &u8) -> bool {
        assert_eq!(*held, 9);
        self.call("arxd_still_named")
    }
    fn set_no_new_privs(&mut self) -> bool {
        self.call("set_no_new_privs")
    }
    fn clear_groups(&mut self) -> bool {
        if self.call("clear_groups") && self.effect("clear_groups") {
            self.creds.groups_empty = true;
        }
        self.fail != Some("clear_groups")
    }
    fn set_gids(&mut self, gid: u32) -> bool {
        assert_eq!(gid, OWNER.1);
        if self.call("set_gids") && self.effect("set_gids") {
            self.creds.gid = Some(gid);
        }
        self.fail != Some("set_gids")
    }
    fn drop_bounding(&mut self) -> bool {
        if self.call("drop_bounding") && self.effect("drop_bounding") {
            self.creds.caps.3 = 0;
        }
        self.fail != Some("drop_bounding")
    }
    fn set_uids(&mut self, uid: u32) -> bool {
        assert_eq!(uid, OWNER.0);
        if self.call("set_uids") && self.effect("set_uids") {
            self.creds.uid = Some(uid);
            // The kernel clears E and P when every UID leaves 0 without keepcaps.
            self.creds.caps.0 = 0;
            self.creds.caps.1 = 0;
        }
        self.fail != Some("set_uids")
    }
    fn clear_capabilities(&mut self) -> bool {
        if self.call("clear_capabilities") && self.effect("clear_capabilities") {
            self.creds.caps = (0, 0, 0, self.creds.caps.3, 0);
        }
        self.fail != Some("clear_capabilities")
    }
    fn inherit_registration(&mut self) -> bool {
        self.call("inherit_registration")
    }
    fn exec(&mut self, held: &u8) {
        assert_eq!(*held, 9);
        self.calls.push("exec");
    }
}

const ORDER: [&str; 25] = [
    "credentials",
    "securebits",
    "nonce",
    "drop_chown",
    "credentials",
    "securebits",
    "connect",
    "send_hello",
    "receive_attest",
    "verify_supervisor",
    "manager_attests",
    "own_evidence",
    "open_arxd",
    "send_attest",
    "receive_go",
    "start_ticks",
    "arxd_still_named",
    "set_no_new_privs",
    "clear_groups",
    "set_gids",
    "drop_bounding",
    "set_uids",
    "clear_capabilities",
    "credentials",
    "securebits",
];

#[test]
fn the_exact_order_drops_chown_before_traffic_and_every_cap_before_exec() {
    let mut k = Fake::new();
    assert_eq!(run(&mut k), Outcome::ExecFailed);
    let mut expected = ORDER.to_vec();
    expected.extend(["inherit_registration", "exec"]);
    assert_eq!(k.calls, expected);
    assert_eq!(
        k.sent,
        [
            (Kind::B1Hello, 0),
            (Kind::B1Attest, Kind::B1Attest.rights())
        ]
    );
    let chown = k.calls.iter().position(|c| *c == "drop_chown").unwrap();
    let connect = k.calls.iter().position(|c| *c == "connect").unwrap();
    assert!(chown < connect, "CAP_CHOWN must go before any socket");
    assert_eq!(Outcome::ExecFailed.status(), 126);
    assert_eq!(Outcome::Refused(Stage::Vector).status(), 7);
}

#[test]
fn a_manager_mismatch_refuses_before_the_attestation_and_any_drop() {
    let mut k = Fake::new();
    k.fail = Some("manager_attests");
    assert_eq!(run(&mut k), Outcome::Refused(Stage::Manager));
    assert_eq!(
        k.sent,
        [(Kind::B1Hello, 0)],
        "no record 3 without the manager"
    );
    let at = k
        .calls
        .iter()
        .position(|c| *c == "manager_attests")
        .unwrap();
    assert_eq!(k.calls[at - 1], "verify_supervisor");
    for later in ["own_evidence", "open_arxd", "set_gids", "set_uids", "exec"] {
        assert!(!k.calls.contains(&later), "{later}");
    }
}

#[test]
fn a_failure_at_every_step_ends_without_exec() {
    let mut names: Vec<&str> = ORDER.to_vec();
    names.extend(["inherit_registration", "vector"]);
    names.sort_unstable();
    names.dedup();
    for name in names {
        let mut k = Fake::new();
        k.fail = Some(name);
        let outcome = run(&mut k);
        assert!(
            matches!(outcome, Outcome::Refused(_)),
            "{name}: {outcome:?}"
        );
        assert_eq!(outcome.status(), 7, "{name}");
        assert!(!k.calls.contains(&"exec"), "{name} reached exec");
    }
}

#[test]
fn a_standalone_or_misprovisioned_start_refuses_before_any_socket() {
    const MISSING_SETPCAP: u64 = B1_START & !0x100;
    const EXTRA: u64 = B1_START | 0x2;
    type Case = (&'static str, fn(&mut Fake));
    let cases: [Case; 12] = [
        ("missing SETPCAP", |k| {
            k.creds.caps = (MISSING_SETPCAP, MISSING_SETPCAP, 0, MISSING_SETPCAP, 0);
        }),
        ("extra cap", |k| k.creds.caps = (EXTRA, EXTRA, 0, EXTRA, 0)),
        ("extra bounding", |k| k.creds.caps.3 = EXTRA),
        ("effective below permitted", |k| k.creds.caps.0 = 0xc1),
        ("inheritable", |k| k.creds.caps.2 = 1),
        ("ambient", |k| k.creds.caps.4 = 1),
        ("no NNP", |k| k.creds.no_new_privs = false),
        ("second thread", |k| k.creds.threads = 2),
        ("nonroot", |k| k.creds.uid = Some(1000)),
        ("mixed gids", |k| k.creds.gid = None),
        ("no inherited filter", |k| k.creds.filtered = false),
        ("securebits", |k| k.securebits = 1),
    ];
    for (name, mutate) in cases {
        let mut k = Fake::new();
        mutate(&mut k);
        assert_eq!(run(&mut k), Outcome::Refused(Stage::Profile), "{name}");
        assert!(!k.calls.contains(&"connect"), "{name} reached a socket");
    }
    // A root run with every capability (the unsupervised Proof 3 vector) refuses too.
    let mut k = Fake::new();
    k.creds.caps = (u64::MAX >> 23, u64::MAX >> 23, 0, u64::MAX >> 23, 0);
    assert_eq!(run(&mut k), Outcome::Refused(Stage::Profile));
}

#[test]
fn a_chown_drop_that_does_not_read_back_refuses_before_connect() {
    let mut k = Fake::new();
    k.skip = Some("drop_chown");
    assert_eq!(run(&mut k), Outcome::Refused(Stage::ChownReadback));
    assert!(!k.calls.contains(&"connect"));
}

#[test]
fn every_tampered_supervisor_field_or_peer_refuses_without_exec() {
    use Tamper::*;
    for (tamper, stage) in [
        (PeerNotParent, Stage::Connect),
        (PeerNotRoot, Stage::Connect),
        (Echo, Stage::Attestation),
        (ZeroLaunch, Stage::Attestation),
        (LaunchIsInvocation, Stage::Attestation),
        (RootOwner, Stage::Attestation),
        (SentinelOwner, Stage::Attestation),
        (WrongSupervisor, Stage::Attestation),
        (WrongChild, Stage::Attestation),
        (WrongClosure, Stage::Attestation),
        (AttestFds, Stage::Attestation),
        (AttestSender, Stage::Attestation),
        (AttestUser, Stage::Attestation),
        (GoTranscript, Stage::Go),
        (GoLaunch, Stage::Go),
        (GoTicks, Stage::Go),
        (GoSender, Stage::Go),
        (Expired, Stage::Attestation),
        (ExpiredBeforeGo, Stage::Go),
    ] {
        let mut k = Fake::new();
        k.tamper = Some(tamper);
        assert_eq!(run(&mut k), Outcome::Refused(stage), "{tamper:?}");
        assert!(!k.calls.contains(&"exec"), "{tamper:?}");
        assert!(!k.calls.contains(&"set_uids"), "{tamper:?}");
    }
}

#[test]
fn a_skipped_drop_is_caught_by_the_final_readback() {
    for skipped in [
        "clear_groups",
        "set_gids",
        "drop_bounding",
        "set_uids",
        "clear_capabilities",
    ] {
        let mut k = Fake::new();
        k.skip = Some(skipped);
        let outcome = run(&mut k);
        // A skipped capability clear is harmless only when setuid already cleared E/P;
        // the bounding, group and ID drops must all read back.
        if skipped == "clear_capabilities" {
            assert_eq!(outcome, Outcome::ExecFailed);
        } else {
            assert_eq!(outcome, Outcome::Refused(Stage::Readback), "{skipped}");
            assert!(!k.calls.contains(&"exec"));
        }
    }
}

#[test]
fn the_three_profiles_are_exact() {
    let c = start();
    assert!(starting_profile(&c, 0));
    assert!(!registering_profile(&c, 0));
    let r = Credentials {
        caps: (B1_REGISTERING, B1_REGISTERING, 0, B1_REGISTERING, 0),
        ..c
    };
    assert!(registering_profile(&r, 0) && !starting_profile(&r, 0));
    let d = Credentials {
        uid: Some(OWNER.0),
        gid: Some(OWNER.1),
        groups_empty: true,
        caps: (0, 0, 0, 0, 0),
        ..c
    };
    assert!(dropped_profile(&d, 0, OWNER));
    for wrong in [
        Credentials {
            groups_empty: false,
            ..d
        },
        Credentials {
            caps: (0, 0, 0, 0x100, 0),
            ..d
        },
        Credentials { uid: Some(0), ..d },
        Credentials {
            no_new_privs: false,
            ..d
        },
    ] {
        assert!(!dropped_profile(&wrong, 0, OWNER));
    }
    assert!(!dropped_profile(&d, 1, OWNER));
}
