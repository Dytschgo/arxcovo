//! Service–actor authority: kernel-observed peers, forged invocations and strict parsing.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::clock::KernelClock;
use rustix::process::{getgid, getpid, getuid};
use std::{sync::mpsc, thread};

const UNIT: &str = "/user.slice/arx-linux-test-actor.service";
const REAL: [u8; 16] = [0x5a; 16];
const FORGED: [u8; 16] = [0xa5; 16];

struct FixtureProbe {
    uid: u32,
    cgroup: &'static str,
}

impl PeerProbe for FixtureProbe {
    fn observe(&self, _: &UnixStream) -> Result<Observed> {
        Ok(Observed {
            facts: PeerFacts {
                pid: 4_242,
                uid: self.uid,
                gid: getgid().as_raw(),
                start_ticks: 77,
                cgroup: self.cgroup.to_owned(),
            },
            pidfd: pidfd_open(getpid(), PidfdFlags::empty())?,
            invocation: REAL,
            image: (1, [2; 16]),
        })
    }
}

fn config(owner: (u32, u32)) -> RouteConfig {
    RouteConfig {
        owner,
        unit_cgroup: UNIT.to_owned(),
        installation: [1; 16],
        boot: [2; 16],
        principal: "owner".to_owned(),
        service: RecordInvocation {
            id: [3; 16],
            pid: std::process::id(),
            start_ticks: 9,
            image: (4, [5; 16]),
        },
        namespaces: [[6; 16], [7; 16], [8; 16], [9; 16]],
        writer_epoch: [10; 16],
        policy_generation: 1,
        workload_policy: [11; 32],
        service_ids: (0, 0),
    }
}

/// Runs one accept against a client that answers the preamble with `invocation`'s `Hello`.
fn attempt(
    probe: FixtureProbe,
    invocation: [u8; 16],
) -> (Result<ActorSession>, tempfile::TempDir, usize) {
    let tmp = crate::service::application::tests::private_temp();
    let base = tmp.path().to_path_buf();
    let owner = (getuid().as_raw(), getgid().as_raw());
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let route =
        ActorRoute::bind(&base, config(owner), Arc::new(probe), Arc::clone(&clock)).unwrap();
    let socket = base.join("installed/runtime/actor.sock");
    let (tx, rx) = mpsc::channel();
    let client = thread::spawn(move || {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut pre = [0; PREAMBLE];
        if stream.read_exact(&mut pre).is_err() {
            return tx.send(0).unwrap();
        }
        let mut session =
            Session::new(Role::Actor, binding_from_preamble(&pre, invocation)).unwrap();
        let deadline = clock.sample().unwrap().release().monotonic_ms + 5_000;
        let hello = session
            .next(Verb::Hello, Scope::default(), deadline, Vec::new())
            .unwrap();
        write_frame(&mut stream, &hello).unwrap();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        tx.send(PREAMBLE + rest.len()).unwrap();
    });
    let accepted = route.accept();
    drop(route);
    client.join().unwrap();
    (accepted, tmp, rx.recv().unwrap())
}

#[test]
fn forged_actor_or_cli_invocation_mints_nothing() {
    if getuid().is_root() {
        return; // verify_actor_peer refuses a root owner by design
    }
    let me = getuid().as_raw();
    // A CLI process (or another invocation) sending `Hello`: the binding differs from the
    // kernel-observed invocation, so accept refuses before any record, epoch or reply.
    let (forged, tmp, read) = attempt(
        FixtureProbe {
            uid: me,
            cgroup: UNIT,
        },
        FORGED,
    );
    assert!(forged.is_err());
    let record = tmp.path().join("installed/owner-enrollment.v1");
    assert!(!record.exists(), "no enrollment record");
    assert_eq!(read, PREAMBLE, "only the preamble was sent; no Enrolled");
    // A peer outside the actor unit or with another uid gets no byte at all.
    for probe in [
        FixtureProbe {
            uid: me,
            cgroup: "/user.slice/other.service",
        },
        FixtureProbe {
            uid: me + 1,
            cgroup: UNIT,
        },
    ] {
        let (refused, tmp, read) = attempt(probe, REAL);
        assert!(refused.is_err());
        assert!(!tmp.path().join("installed/owner-enrollment.v1").exists());
        assert_eq!(read, 0, "no preamble");
    }
}

#[test]
fn procfs_facts_parse_strictly() {
    let stat = "42 (a) b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20";
    assert_eq!(start_ticks(stat).unwrap(), 987_654);
    assert!(start_ticks("42 (x) S 1 2").is_err());
    let env = b"A=1\0INVOCATION_ID=0123456789abcdef0123456789abcdef\0B=2\0";
    assert_eq!(environ_invocation(env).unwrap()[0], 0x01);
    assert!(environ_invocation(b"A=1\0").is_err(), "missing");
    let twice = [&env[..], &env[..]].concat();
    assert!(environ_invocation(&twice).is_err(), "duplicate");
}

#[test]
fn enrolled_body_is_bounded_and_nonzero() {
    let mut body = 7u64.to_le_bytes().to_vec();
    body.extend_from_slice(&[1; 16]);
    body.extend_from_slice(b"owner");
    assert_eq!(
        decode_enrolled(&body).unwrap(),
        (7, [1; 16], "owner".to_owned())
    );
    assert!(decode_enrolled(&body[..24]).is_err(), "no principal");
    let mut zero = body.clone();
    zero[..8].fill(0);
    assert!(decode_enrolled(&zero).is_err(), "zero epoch");
    let mut long = body;
    long.extend_from_slice(&[b'a'; 300]);
    assert!(decode_enrolled(&long).is_err(), "principal bound");
}

#[test]
fn revoke_ack_decode_is_strict() {
    let mut body = 9u64.to_le_bytes().to_vec();
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&[3; 16]);
    body.push(2);
    let ack = RevokeAck::decode(&body).unwrap();
    assert_eq!((ack.epoch, ack.effects.len()), (9, 1));
    assert!(
        RevokeAck::decode(&body[..body.len() - 1]).is_none(),
        "truncated"
    );
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(RevokeAck::decode(&trailing).is_none(), "trailing");
    let mut unknown = body;
    *unknown.last_mut().unwrap() = 3;
    assert!(RevokeAck::decode(&unknown).is_none(), "unknown report");
}
