//! The production surface over the inert synthetic exchange fixtures, plus
//! real-kernel refusals at the absent production endpoint.
use super::super::native_transport::{Monotonic, NativeKernel};
use super::super::tests::{BIND, CALL, Lab, ROOT, digest, lab, pins, qualified, reply, root_lab};
use super::super::{CAP, Candidate, Completed, Credentials, Missing, Role, Step};
use super::*;
use crate::service::owner_agreement::owner_lookup::tests::{Evidence, paired::provider};

fn client(l: &mut Lab) -> Result<Agreement, LookupRefusal> {
    l.client_inner(BIND, 100, qualified, Some(&mut provider(false)))
        .map_err(LookupRefusal::from)
}

fn service(l: &mut Lab, horizon: Ns) -> Result<(), LookupRefusal> {
    l.serve_inner(horizon, qualified, Some(&mut provider(false)))
        .map_err(LookupRefusal::from)
}

fn request(challenge: u8) -> Vec<u8> {
    codec::encode_request(
        Call {
            challenge: [challenge; 32],
            ..CALL
        },
        5,
    )
    .unwrap()
}

#[test]
fn exact_agreement_binds_the_compared_account() {
    let mut l = lab(Role::Candidate);
    let agreed = client(&mut l).unwrap();
    assert_eq!(
        (agreed.uid, agreed.primary_gid, agreed.administrative),
        (1061, 1072, false)
    );
    let sent = codec::decode_request(&l.kernel.sent, CALL.epoch, 5).unwrap();
    assert!(sent == CALL);
}

#[test]
fn disagreement_refuses_after_a_complete_exchange() {
    let mut l = lab(Role::Candidate);
    l.kernel.incoming = reply(CALL, true);
    assert_eq!(client(&mut l).err(), Some(LookupRefusal::Disagreement));
    assert!(!l.kernel.sent.is_empty());
}

#[test]
fn malformed_and_stale_replies_refuse() {
    let mut extra = lab(Role::Candidate);
    extra.kernel.incoming.push(0);
    assert_eq!(client(&mut extra).err(), Some(LookupRefusal::Malformed));

    let mut short = lab(Role::Candidate);
    short.kernel.incoming.truncate(40);
    assert_eq!(client(&mut short).err(), Some(LookupRefusal::Malformed));

    let mut other = lab(Role::Candidate);
    other.kernel.incoming = reply(
        Call {
            challenge: [8; 32],
            ..CALL
        },
        false,
    );
    assert_eq!(client(&mut other).err(), Some(LookupRefusal::Stale));
}

#[test]
fn wrong_peer_credentials_refuse_before_any_request() {
    let mut changed = lab(Role::Candidate);
    changed.kernel.task.uids[1] += 1;
    assert_eq!(client(&mut changed).err(), Some(LookupRefusal::Peer));
    assert!(changed.kernel.sent.is_empty());

    let mut gid = lab(Role::Candidate);
    gid.kernel.socket.peer.gid += 1;
    assert_eq!(client(&mut gid).err(), Some(LookupRefusal::Peer));
    assert!(gid.kernel.sent.is_empty());

    let mut cred = lab(Role::Candidate);
    cred.kernel.socket.passcred = false;
    assert_eq!(client(&mut cred).err(), Some(LookupRefusal::Peer));
    assert!(cred.kernel.sent.is_empty());
}

// Proof 2 enrolls a non-root candidate. Under that enrollment root on
// either end still refuses, before any record or ledger slot.
#[test]
fn non_root_enrollment_refuses_root_on_either_end() {
    let root = Credentials {
        pid: 40,
        uid: 0,
        gid: 0,
    };
    let mut local = lab(Role::Candidate);
    assert_eq!(local.candidate, Candidate::Unprivileged);
    local.kernel.socket.local = root;
    assert_eq!(client(&mut local).err(), Some(LookupRefusal::Peer));
    assert!(local.kernel.sent.is_empty() && local.cookies.is_empty());

    let mut peer = lab(Role::Service);
    peer.kernel.socket.peer = root;
    peer.kernel.task.pid = root.pid;
    peer.kernel.task.tgid = root.pid;
    peer.kernel.task.uids = [0; 4];
    peer.kernel.task.gids = [0; 4];
    peer.manager.value.main = root;
    assert_eq!(service(&mut peer, 120), Err(LookupRefusal::Peer));
    assert!(peer.kernel.sent.is_empty() && peer.challenges.is_empty());
    assert!(peer.cookies.is_empty() && peer.manager.n == 0);

    for (local, peer) in [(true, false), (false, true)] {
        let mut l = lab(if local {
            Role::Service
        } else {
            Role::Candidate
        });
        if local {
            l.kernel.socket.local = root;
        }
        if peer {
            l.kernel.socket.peer = root;
        }
        assert_eq!(run_role(&mut l), Err(LookupRefusal::Peer));
        assert!(l.kernel.sent.is_empty() && l.cookies.is_empty());
    }
}

fn run_role(l: &mut Lab) -> Result<(), LookupRefusal> {
    match l.role {
        Role::Candidate => client(l).map(|_| ()),
        Role::Service => service(l, 120),
    }
}

// Root on the service end refuses under every enrollment.
#[test]
fn service_end_is_never_root_even_with_a_root_candidate() {
    let mut candidate = root_lab(Role::Candidate);
    candidate.kernel.socket.peer = ROOT;
    assert_eq!(client(&mut candidate).err(), Some(LookupRefusal::Peer));
    let mut candidate = root_lab(Role::Candidate);
    candidate.kernel.socket.peer.uid = 0;
    assert_eq!(client(&mut candidate).err(), Some(LookupRefusal::Peer));
    let mut candidate = root_lab(Role::Candidate);
    candidate.kernel.socket.peer.gid = 0;
    assert_eq!(client(&mut candidate).err(), Some(LookupRefusal::Peer));
    assert!(candidate.kernel.sent.is_empty() && candidate.cookies.is_empty());

    for enrolled in [lab, root_lab] {
        let mut service_root = enrolled(Role::Service);
        service_root.kernel.socket.local = Credentials {
            pid: 12,
            uid: 0,
            gid: 0,
        };
        assert_eq!(service(&mut service_root, 120), Err(LookupRefusal::Peer));
        assert!(service_root.kernel.sent.is_empty() && service_root.cookies.is_empty());
    }
}

#[test]
fn enrolled_root_candidate_agrees_with_a_non_root_service() {
    let mut c = root_lab(Role::Candidate);
    let agreed = client(&mut c).unwrap();
    assert_eq!((agreed.uid, agreed.primary_gid), (1061, 1072));
    assert!(codec::decode_request(&c.kernel.sent, CALL.epoch, 5).unwrap() == CALL);

    let mut s = root_lab(Role::Service);
    service(&mut s, 120).unwrap();
    let mut groups = [0; codec::GROUPS];
    assert!(codec::decode_reply(&s.kernel.sent, CALL, 5, &mut groups).is_ok());
    assert_eq!(
        (s.cookies.len(), s.challenges.len(), s.draining.len()),
        (1, 1, 1)
    );
}

// A root peer must still be exactly the enrolled candidate.
#[test]
fn root_enrollment_still_refuses_a_mismatched_uid_pid_or_unit() {
    for case in 0..12 {
        let mut l = root_lab(Role::Service);
        let k = &mut l.kernel;
        let expected = match case {
            0 => {
                k.socket.peer.uid = 21;
                LookupRefusal::Peer
            }
            1 => {
                k.socket.peer.gid = 31;
                LookupRefusal::Peer
            }
            2 => {
                k.socket.peer.pid = 1;
                LookupRefusal::Peer
            }
            3 => {
                k.task.uids[1] = 21;
                LookupRefusal::Peer
            }
            4 => {
                k.task.gids[3] = 31;
                LookupRefusal::Peer
            }
            5 => {
                k.task.pid += 1;
                LookupRefusal::Peer
            }
            6 => {
                l.manager.value.main.pid += 1;
                LookupRefusal::Peer
            }
            7 => {
                l.manager.value.unit.id = "other.service".into();
                LookupRefusal::Peer
            }
            8 => {
                l.manager.value.unit = l.pins.service.clone();
                LookupRefusal::Peer
            }
            9 => {
                l.manager.value.invocation = [0; 16];
                LookupRefusal::Peer
            }
            10 => {
                l.manager.value.main = Credentials {
                    uid: 21,
                    gid: 31,
                    ..ROOT
                };
                LookupRefusal::Peer
            }
            _ => {
                l.manager.value.active = false;
                LookupRefusal::Peer
            }
        };
        assert_eq!(service(&mut l, 120), Err(expected), "case {case}");
        assert!(l.kernel.sent.is_empty(), "case {case}");
        assert!(
            l.cookies.is_empty() && l.challenges.is_empty(),
            "case {case}"
        );
    }
    for local in [
        Credentials { uid: 21, ..ROOT },
        Credentials { gid: 31, ..ROOT },
        Credentials { pid: 1, ..ROOT },
        Credentials {
            pid: 11,
            uid: 21,
            gid: 31,
        },
    ] {
        let mut l = root_lab(Role::Candidate);
        l.kernel.socket.local = local;
        assert_eq!(client(&mut l).err(), Some(LookupRefusal::Peer));
        assert!(l.kernel.sent.is_empty() && l.cookies.is_empty());
    }
}

#[test]
fn deadline_refuses_before_and_after_the_request() {
    let mut late = lab(Role::Candidate);
    assert_eq!(
        late.client_inner(BIND, 5, qualified, Some(&mut provider(false)))
            .map_err(LookupRefusal::from)
            .err(),
        Some(LookupRefusal::Expired)
    );
    assert!(late.kernel.sent.is_empty());

    let mut control = lab(Role::Candidate);
    client(&mut control).unwrap();
    let mut mid = lab(Role::Candidate);
    mid.clock.fault = Some((control.clock.n, 100));
    assert_eq!(client(&mut mid).err(), Some(LookupRefusal::Expired));
    assert!(!mid.kernel.sent.is_empty());
}

#[test]
fn unavailable_qualification_and_custody_loss_refuse() {
    let mut unqualified = lab(Role::Candidate);
    assert_eq!(
        unqualified
            .client_inner(
                BIND,
                100,
                |_| Err::<Evidence, _>(Missing),
                Some(&mut provider(false))
            )
            .map_err(LookupRefusal::from)
            .err(),
        Some(LookupRefusal::Unavailable)
    );
    assert!(unqualified.kernel.sent.is_empty());

    let mut lost = lab(Role::Candidate);
    lost.custody.value.files.passwd = b"changed";
    assert_eq!(client(&mut lost).err(), Some(LookupRefusal::Custody));
    assert!(lost.kernel.sent.is_empty());
}

#[test]
fn agree_refuses_an_expired_qualification_before_dispatch() {
    let mut l = lab(Role::Candidate);
    assert_eq!(
        l.agree(BIND, 100, |_| Ok(Evidence::expired())).err(),
        Some(LookupRefusal::Unverified)
    );
    assert!(l.kernel.sent.is_empty());
    assert_eq!(l.custody.steps, [Step::Acquire, Step::InitialNames]);
}

#[test]
fn service_role_cannot_agree_and_client_role_cannot_serve() {
    let mut s = lab(Role::Service);
    assert_eq!(
        s.agree(BIND, 100, |_| Ok(Evidence::qualified())).err(),
        Some(LookupRefusal::NotEnrolled)
    );
    let mut c = lab(Role::Candidate);
    assert_eq!(service(&mut c, 120), Err(LookupRefusal::NotEnrolled));
}

// Serve with a fresh fixture connection per iteration, `stop` horizons in.
fn serve_loop(
    l: &mut Lab,
    stop: usize,
    mut each: impl FnMut(&mut Lab, usize),
    mut healthy: impl FnMut(&mut Lab, usize) -> Option<Stopped>,
) -> (Stopped, usize) {
    let served = std::cell::Cell::new(0);
    let mut horizons = 0;
    let stopped = l.serve_loop(
        |_| {
            horizons += 1;
            if horizons > stop {
                Err(Missing)
            } else {
                Ok(120)
            }
        },
        |rt, horizon| {
            rt.kernel.reset();
            each(rt, served.get());
            served.set(served.get() + 1);
            rt.serve_inner(horizon, qualified, Some(&mut provider(false)))
        },
        |rt| healthy(rt, served.get()),
    );
    (stopped, served.get())
}

fn decodes(l: &Lab, challenge: u8) -> bool {
    let call = Call {
        challenge: [challenge; 32],
        ..CALL
    };
    let mut groups = [0; codec::GROUPS];
    codec::decode_reply(&l.kernel.sent, call, 5, &mut groups).is_ok()
}

#[test]
fn service_loop_closes_refused_connections_and_keeps_serving() {
    let mut s = lab(Role::Service);
    let mut replies = 0;
    let (stopped, served) = serve_loop(
        &mut s,
        5,
        |rt, n| {
            // A malformed, a replayed and a short request between good ones.
            rt.kernel.incoming = request(match n {
                3 => 1,
                _ => u8::try_from(n + 1).unwrap(),
            });
            match n {
                1 => rt.kernel.incoming.push(0),
                4 => rt.kernel.incoming.truncate(40),
                _ => {}
            }
        },
        |rt, n| {
            if matches!(n, 1 | 3) && decodes(rt, u8::try_from(n).unwrap()) {
                replies += 1;
            }
            None
        },
    );
    assert_eq!((stopped, served), (Stopped::Listener, 5));
    assert_eq!(replies, 2);
    // Two exchanges completed. The malformed, replayed and short records
    // came from the authenticated candidate, so their cookies stay held.
    assert_eq!(s.cookies.len(), 5);
    assert_eq!(s.draining.len(), 2);
    assert!(s.challenges.contains(&[1; 32]) && s.challenges.contains(&[3; 32]));
}

#[test]
fn service_loop_refuses_replay_and_expiry_per_connection() {
    let mut s = lab(Role::Service);
    let (stopped, served) = serve_loop(
        &mut s,
        3,
        |rt, n| rt.kernel.incoming = request(if n < 2 { 9 } else { 10 }),
        |_, _| None,
    );
    assert_eq!((stopped, served), (Stopped::Listener, 3));
    assert_eq!(s.draining.len(), 2);
    assert_eq!(s.challenges.len(), 2);

    let mut expired = lab(Role::Service);
    assert_eq!(service(&mut expired, 5), Err(LookupRefusal::Expired));
    assert!(expired.kernel.sent.is_empty());

    let mut never = lab(Role::Service);
    let stopped = never.serve_loop(|_| Err(Missing), |_, _| unreachable!(), |_| None);
    assert_eq!(stopped, Stopped::Listener);
}

// ADR 0101 D2-2 activation (owner 2026-12-14): the world-connectable socket
// must not let any local process stop the service or spend its ledger.
#[test]
fn fifty_unauthorized_peers_leave_no_record_and_the_service_keeps_serving() {
    for enrolled in [lab, root_lab] {
        let mut s = enrolled(Role::Service);
        let good = (s.kernel.socket, s.kernel.task, s.manager.value.clone());
        let mut checks = 0;
        let mut ok = 0;
        let (stopped, served) = serve_loop(
            &mut s,
            51,
            |rt, n| {
                (rt.kernel.socket.peer, rt.kernel.task) = (good.0.peer, good.1);
                rt.kernel.socket.passcred = true;
                rt.manager.value = good.2.clone();
                let k = &mut rt.kernel;
                let other = Credentials {
                    pid: 700 + u32::try_from(n).unwrap(),
                    uid: 1500 + u32::try_from(n).unwrap(),
                    gid: 1500 + u32::try_from(n).unwrap(),
                };
                match n % 10 {
                    // Another local user, by SO_PEERCRED and pidfd alike.
                    0 => {
                        k.socket.peer = other;
                        k.task.pid = other.pid;
                        k.task.tgid = other.pid;
                        k.task.uids = [other.uid; 4];
                        k.task.gids = [other.gid; 4];
                    }
                    1 => k.socket.peer.uid = other.uid,
                    2 => k.socket.peer.gid = other.gid,
                    3 => k.task.uids[2] = other.uid,
                    4 => k.socket.passcred = false,
                    // The right credentials in another unit or invocation.
                    5 => rt.manager.value.unit.id = "attacker.service".into(),
                    6 => rt.manager.value.invocation = [0; 16],
                    7 => rt.manager.value.main.pid = other.pid,
                    8 => rt.manager.value.running = false,
                    _ => k.socket.peer.pid = 1,
                }
                if n == 50 {
                    (k.socket.peer, k.task) = (good.0.peer, good.1);
                    k.socket.passcred = true;
                    rt.manager.value = good.2.clone();
                }
                rt.kernel.reset();
                rt.kernel.incoming = request(if n == 50 { 77 } else { 66 });
            },
            |rt, n| {
                checks += 1;
                if n <= 50 {
                    // No refused peer reached a ledger slot or a reply.
                    assert!(rt.cookies.is_empty() && rt.challenges.is_empty(), "{n}");
                    assert!(rt.kernel.sent.is_empty() && rt.draining.is_empty(), "{n}");
                } else if decodes(rt, 77) {
                    ok += 1;
                }
                None
            },
        );
        assert_eq!(
            (stopped, served, checks, ok),
            (Stopped::Listener, 51, 51, 1)
        );
        assert_eq!(
            (s.cookies.len(), s.challenges.len(), s.draining.len()),
            (1, 1, 1)
        );
        assert!(s.challenges.contains(&[77; 32]));
    }
}

#[test]
fn only_fatal_refusals_exhaustion_or_failed_health_stop_the_loop() {
    // Own custody of the enrolled view lost.
    let mut s = lab(Role::Service);
    s.custody.value.files.group = b"changed";
    let (stopped, served) = serve_loop(
        &mut s,
        10,
        |rt, _| rt.kernel.incoming = request(1),
        |_, _| None,
    );
    assert_eq!(
        (stopped, served),
        (Stopped::Refused(LookupRefusal::Custody), 1)
    );

    // A candidate-role runtime is never enrolled to serve.
    let mut c = lab(Role::Candidate);
    let stopped = c.serve_loop(
        |_| Ok(120),
        |rt, h| rt.serve_inner(h, qualified, None),
        |_| None,
    );
    assert_eq!(stopped, Stopped::Refused(LookupRefusal::NotEnrolled));

    // Own credentials changed.
    let mut s = lab(Role::Service);
    let (stopped, served) = serve_loop(
        &mut s,
        10,
        |rt, n| rt.kernel.incoming = request(u8::try_from(n + 1).unwrap()),
        |_, n| (n == 2).then_some(Stopped::Credentials),
    );
    assert_eq!((stopped, served), (Stopped::Credentials, 2));

    // Every slot held by a record that never rotates out.
    let mut s = lab(Role::Service);
    s.cookies.extend(1..=256);
    let (stopped, served) = serve_loop(
        &mut s,
        10,
        |rt, _| rt.kernel.incoming = request(1),
        |_, _| None,
    );
    assert_eq!(
        (stopped, served),
        (Stopped::Refused(LookupRefusal::Unavailable), 1)
    );

    // Under rotation a full ledger with a completed record is only a
    // transient refusal.
    let mut s = root_lab(Role::Service);
    service(&mut s, 120).unwrap();
    s.cookies.extend(1000..1256);
    let (stopped, served) = serve_loop(
        &mut s,
        3,
        |rt, _| rt.kernel.incoming = request(2),
        |_, _| None,
    );
    assert_eq!((stopped, served), (Stopped::Listener, 3));
}

// An own view of the enrolled custody that cannot be read stops the
// production service exactly like a changed one. A per-peer observation that
// is unavailable refuses only that connection.
#[test]
fn unavailable_own_view_stops_the_production_service() {
    for unavailable in [true, false] {
        let mut s = root_lab(Role::Service);
        if unavailable {
            s.custody.unavailable = true;
        } else {
            s.custody.value.files.group = b"changed";
        }
        let (stopped, served) = serve_loop(
            &mut s,
            10,
            |rt, _| rt.kernel.incoming = request(1),
            |_, _| None,
        );
        assert_eq!(
            (stopped, served),
            (Stopped::Refused(LookupRefusal::Custody), 1),
            "unavailable {unavailable}"
        );
        assert!(s.kernel.sent.is_empty() && s.kernel.limits.is_empty());
        assert!(s.cookies.is_empty() && s.challenges.is_empty());
    }

    // Unavailable per-peer evidence: each connection refuses, the loop goes on.
    let mut s = root_lab(Role::Service);
    let mut horizons = 0;
    let mut refused = 0;
    let stopped = s.serve_loop(
        |_| {
            horizons += 1;
            if horizons > 3 { Err(Missing) } else { Ok(120) }
        },
        |rt, horizon| {
            rt.kernel.reset();
            rt.kernel.incoming = request(u8::try_from(fresh(rt)).unwrap());
            let result = rt.serve_inner(
                horizon,
                |_| Err::<Evidence, _>(Missing),
                Some(&mut provider(false)),
            );
            if result == Err(Stop::Missing) {
                refused += 1;
            }
            result
        },
        |_| None,
    );
    assert_eq!((stopped, refused), (Stopped::Listener, 3));

    // Proof 2 keeps its audited per-call Missing for its own view.
    let mut l = lab(Role::Service);
    l.custody.unavailable = true;
    assert_eq!(
        l.serve_inner(120, qualified, Some(&mut provider(false))),
        Err(Stop::Missing)
    );
}

// A fresh challenge per connection: one more than the records held.
fn fresh(l: &Lab) -> usize {
    l.challenges.len() + 1
}

// Serve `count` connections at clock `base`, challenges numbered from
// `first`, each with `deadline`. Returns how each connection ended.
fn serve_at(
    l: &mut Lab,
    first: usize,
    count: usize,
    (base, deadline): (Ns, Ns),
) -> (Stopped, Vec<&'static str>) {
    let mut ends = Vec::new();
    let mut horizons = 0;
    let mut next = first;
    let stopped = l.serve_loop(
        |_| {
            horizons += 1;
            if horizons > count {
                Err(Missing)
            } else {
                Ok(deadline + 20)
            }
        },
        |rt, horizon| {
            let call = Call {
                challenge: digest(next),
                deadline_ns: deadline,
                ..CALL
            };
            next += 1;
            rt.kernel.reset();
            rt.clock.base = base;
            rt.custody.deadline = deadline;
            rt.kernel.incoming = codec::encode_request(call, base).unwrap();
            let qualify = move |c: Call<'_>| {
                assert_eq!(c.deadline_ns, deadline);
                Ok(Evidence::qualified())
            };
            let result = rt.serve_inner(horizon, qualify, Some(&mut provider(false)));
            ends.push(match &result {
                Ok(()) => "served",
                Err(Stop::Capacity) => "capacity",
                Err(_) => "other",
            });
            result
        },
        |_| None,
    );
    (stopped, ends)
}

// Astra blocker 2: the service samples a fresh clock before it rotates, so a
// ledger full of completed records recovers once their deadlines pass.
#[test]
fn service_loop_recovers_after_completed_deadlines_pass() {
    let mut s = root_lab(Role::Service);
    let (stopped, ends) = serve_at(&mut s, 0, CAP, (5, 100));
    assert_eq!(stopped, Stopped::Listener);
    assert!(ends.len() == CAP && ends.iter().all(|e| *e == "served"));
    assert_eq!(
        (s.challenges.len(), s.cookies.len(), s.completed.len()),
        (CAP, CAP, CAP)
    );

    // Full of unexpired completed records: a transient refusal per
    // connection, each one accepted and closed, and nothing evicted.
    let frozen = (s.challenges.clone(), s.cookies.clone());
    let opened = s.kernel.limits.len();
    let (stopped, ends) = serve_at(&mut s, CAP, 3, (50, 100));
    assert_eq!((stopped, ends), (Stopped::Listener, vec!["capacity"; 3]));
    assert_eq!((s.challenges.clone(), s.cookies.clone()), frozen);
    assert_eq!(s.kernel.limits.len(), opened + 3);
    assert!(!s.exhausted() && s.floor == 0);

    // Past the earliest completion deadline the next legitimate lookup
    // rotates exactly one record out and is served.
    let (stopped, ends) = serve_at(&mut s, CAP + 3, 1, (101, 300));
    assert_eq!((stopped, ends), (Stopped::Listener, vec!["served"]));
    assert_eq!((s.challenges.len(), s.cookies.len()), (CAP, CAP));
    assert!(!s.challenges.contains(&digest(0)) && s.challenges.contains(&digest(CAP + 3)));
    assert!((CAP..CAP + 3).all(|i| !s.challenges.contains(&digest(i))));
    assert_eq!(s.floor, 100);
}

#[test]
fn every_stop_has_one_sanitized_class() {
    use codec::Error as C;
    use lookup::Error as L;
    let cases = [
        (Stop::Enrollment, LookupRefusal::NotEnrolled),
        (Stop::Missing, LookupRefusal::Unavailable),
        (Stop::Capacity, LookupRefusal::Unavailable),
        (Stop::Lookup(L::Unavailable), LookupRefusal::Unavailable),
        (Stop::Clock, LookupRefusal::Expired),
        (Stop::Codec(C::Expired), LookupRefusal::Expired),
        (Stop::Peer, LookupRefusal::Peer),
        (Stop::Manager, LookupRefusal::Peer),
        (Stop::Frame, LookupRefusal::Malformed),
        (Stop::Codec(C::Malformed), LookupRefusal::Malformed),
        (Stop::Codec(C::Incomplete), LookupRefusal::Malformed),
        (Stop::Replay, LookupRefusal::Stale),
        (Stop::Codec(C::Context), LookupRefusal::Stale),
        (Stop::Custody, LookupRefusal::Custody),
        (Stop::Decision, LookupRefusal::Unverified),
        (Stop::Lookup(L::InvalidLogin), LookupRefusal::Unverified),
        (Stop::Lookup(L::Malformed), LookupRefusal::Unverified),
        (Stop::Lookup(L::Inconsistent), LookupRefusal::Unverified),
        (Stop::Lookup(L::Unverified), LookupRefusal::Unverified),
    ];
    for (stop, class) in cases {
        assert_eq!(LookupRefusal::from(stop), class);
    }
    for (refusal, class) in [
        (Refusal::Disagreement, LookupRefusal::Disagreement),
        (Refusal::StoredIdsChanged, LookupRefusal::Disagreement),
        (Refusal::InvalidLogin, LookupRefusal::Ineligible),
        (Refusal::Ineligible, LookupRefusal::Ineligible),
        (Refusal::MissingLocal, LookupRefusal::Unverified),
        (Refusal::Ambiguous, LookupRefusal::Unverified),
        (Refusal::Incomplete, LookupRefusal::Unverified),
        (Refusal::Malformed, LookupRefusal::Malformed),
    ] {
        assert_eq!(LookupRefusal::from(Stop::Local(refusal)), class);
        assert_eq!(LookupRefusal::from(Stop::Compare(refusal)), class);
    }
    let labels: std::collections::BTreeSet<_> = [
        LookupRefusal::NotEnrolled,
        LookupRefusal::Unavailable,
        LookupRefusal::Expired,
        LookupRefusal::Peer,
        LookupRefusal::Malformed,
        LookupRefusal::Stale,
        LookupRefusal::Custody,
        LookupRefusal::Unverified,
        LookupRefusal::Disagreement,
        LookupRefusal::Ineligible,
    ]
    .map(LookupRefusal::label)
    .into();
    assert_eq!(labels.len(), 10);
    assert!(
        labels
            .iter()
            .all(|l| l.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
    );
}

#[test]
fn production_endpoint_is_fixed_and_distinct_from_the_proof() {
    assert_eq!(ENDPOINT, "/run/arxcovo-lookup/exchange.sock");
    assert_ne!(ENDPOINT, "/run/arxcovo-account-proof/exchange.sock");
    assert!(ENDPOINT.len() < 108);
}

#[derive(Default)]
struct Spy {
    ready: usize,
    healthy: usize,
    accept: bool,
}

impl Host for Spy {
    fn ready(&mut self) -> bool {
        self.ready += 1;
        self.accept
    }
    fn healthy(&mut self) -> bool {
        self.healthy += 1;
        false
    }
}

// The runner is never sealed against exec and has no installed release, so
// the production body refuses at its seal check (`Unavailable`), or at the
// release verifier (`NotEnrolled`) on a runner already under a filter or off
// x86_64, before any bind, readiness or health probe.
#[test]
fn an_unsealed_or_unverified_service_refuses_before_binding_or_readiness() {
    let mut spy = Spy::default();
    assert!(matches!(
        run(&mut spy),
        Stopped::Refused(LookupRefusal::Unavailable | LookupRefusal::NotEnrolled)
    ));
    assert_eq!((spy.ready, spy.healthy), (0, 0));
    assert!(std::fs::symlink_metadata(ENDPOINT).is_err());
}

struct NoManager;
impl Manager<super::super::native_transport::Pidfd> for NoManager {
    fn observe(
        &mut self,
        _: &super::super::native_transport::Pidfd,
        _: Ns,
    ) -> Observation<super::super::Managed> {
        Err(Missing)
    }
}

struct FixedView;
impl Custody<super::super::native_transport::Pidfd> for FixedView {
    fn limit(&mut self, _: Ns) -> Observation<()> {
        Err(Missing)
    }
    fn sample(&mut self, _: Step, _: Ns) -> Observation<super::super::Sample<'_>> {
        Err(Missing)
    }
    fn observe(
        &mut self,
        _: Option<&super::super::native_transport::Pidfd>,
        _: Ns,
    ) -> Observation<super::super::View<'_>> {
        Ok(super::super::tests::VIEW)
    }
}

// Real kernel: readiness follows a listening bind, and a refused connection
// (here from this same process) reaches the health check, not a stop.
#[test]
fn readiness_follows_the_listening_bind_and_refusals_reach_the_health_check() {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let name = format!(
        "arx-lookup-test-{}-{:x}",
        std::process::id(),
        Monotonic.now().unwrap()
    );
    let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
    let runtime = |pins| {
        Runtime::production(
            Role::Service,
            pins,
            (
                NativeKernel::service_at(&address).unwrap(),
                NoManager,
                FixedView,
                Monotonic,
            ),
        )
    };
    let serve = |rt: &mut Runtime<'_, NativeKernel, NoManager, FixedView, Monotonic>, until| {
        rt.serve(until, |_| Err::<Evidence, _>(Missing))
    };

    let mut invalid = pins();
    invalid.bus_id = [0; 16];
    let mut spy = Spy::default();
    assert_eq!(
        service::start(runtime(invalid), &mut spy, serve),
        Stopped::Refused(LookupRefusal::NotEnrolled)
    );
    assert_eq!((spy.ready, spy.healthy), (0, 0));

    let mut spy = Spy::default();
    assert_eq!(
        service::start(runtime(pins()), &mut spy, serve),
        Stopped::Readiness
    );
    assert_eq!((spy.ready, spy.healthy), (1, 0));

    // Queue one connection before the first accept, then serve it.
    let mut spy = Spy {
        accept: true,
        ..Spy::default()
    };
    let rt = runtime(pins());
    let peer = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    net::connect(&peer, &address).unwrap();
    assert_eq!(service::start(rt, &mut spy, serve), Stopped::Credentials);
    assert_eq!((spy.ready, spy.healthy), (1, 1));
}

#[test]
fn activation_stops_before_readiness_without_the_endpoint_directory() {
    if std::path::Path::new("/run/arxcovo-lookup").exists() {
        return;
    }
    let mut spy = Spy {
        accept: true,
        ..Spy::default()
    };
    let enrollment = service::Enrollment {
        pins: pins(),
        manager: NoManager,
        custody: FixedView,
        qualify: |_: Call<'_>| Err::<Evidence, _>(Missing),
    };
    assert_eq!(service::activate(enrollment, &mut spy), Stopped::Listener);
    assert_eq!((spy.ready, spy.healthy), (0, 0));
}

// Invalid pins refuse as not enrolled before any bind, with or without the
// endpoint directory, and leave no socket node.
#[test]
fn activation_refuses_invalid_pins_before_binding() {
    let parent = std::path::Path::new("/run/arxcovo-lookup");
    let before = (parent.exists(), std::fs::symlink_metadata(ENDPOINT).is_ok());
    let mut invalid = pins();
    invalid.bus_id = [0; 16];
    let mut spy = Spy {
        accept: true,
        ..Spy::default()
    };
    let enrollment = service::Enrollment {
        pins: invalid,
        manager: NoManager,
        custody: FixedView,
        qualify: |_: Call<'_>| Err::<Evidence, _>(Missing),
    };
    assert_eq!(
        service::activate(enrollment, &mut spy),
        Stopped::Refused(LookupRefusal::NotEnrolled)
    );
    assert_eq!((spy.ready, spy.healthy), (0, 0));
    let after = (parent.exists(), std::fs::symlink_metadata(ENDPOINT).is_ok());
    assert_eq!(after, before);
}

// Real kernel: a production ledger transiently full of unexpired completed
// records accepts and closes the pending connection, so the peer sees an
// immediate close and the listener blocks again instead of waking for the
// same peer. Once a deadline passes, rotation lets the next one through.
#[test]
fn transient_capacity_drains_the_pending_connection_and_rotation_recovers() {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use std::os::fd::OwnedFd;
    let name = format!(
        "arx-lookup-drain-{}-{:x}",
        std::process::id(),
        Monotonic.now().unwrap()
    );
    let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
    let kernel = NativeKernel::service_at(&address).unwrap();
    let mut rt = Runtime::production(
        Role::Service,
        pins(),
        (kernel, NoManager, FixedView, Monotonic),
    )
    .unwrap();
    let later = Monotonic.now().unwrap() + 3_600_000_000_000;
    for index in 0..CAP {
        let cookie = 1 + u64::try_from(index).unwrap();
        rt.challenges.insert(digest(index));
        rt.cookies.insert(cookie);
        rt.completed.push_back(Completed {
            challenge: digest(index),
            cookie,
            deadline: later,
        });
    }
    let connect = || {
        let peer = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        net::connect(&peer, &address).unwrap();
        peer
    };
    let closed = |peer: &OwnedFd| {
        let mut fds = [PollFd::new(peer, PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default())).unwrap();
        fds[0].revents().contains(PollFlags::HUP)
    };
    let serve = |rt: &mut Runtime<'_, NativeKernel, NoManager, FixedView, Monotonic>, until| {
        rt.serve(until, |_| Err::<Evidence, _>(Missing))
    };

    let peer = connect();
    assert!(rt.kernel.pending() && !closed(&peer));
    let mut horizons = 0;
    let mut capacity = Vec::new();
    let stopped = rt.serve_loop(
        |rt| {
            horizons += 1;
            if horizons > 1 {
                // Nothing is left to wake the next wait.
                assert!(!rt.kernel.pending(), "the refused connection stayed queued");
                return Err(Missing);
            }
            Monotonic.now()?.checked_add(WINDOW).ok_or(Missing)
        },
        |rt, until| {
            let result = serve(rt, until);
            capacity.push(result == Err(Stop::Capacity));
            result
        },
        |_| None,
    );
    assert_eq!((stopped, horizons), (Stopped::Listener, 2));
    assert_eq!(capacity, [true]);
    assert!(closed(&peer), "the refused peer was left open");
    assert_eq!(
        (rt.challenges.len(), rt.cookies.len(), rt.completed.len()),
        (CAP, CAP, CAP)
    );
    assert_eq!(rt.floor, 0);

    // The earliest completion deadline has now passed.
    rt.completed[0].deadline = Monotonic.now().unwrap();
    let peer = connect();
    let mut horizons = 0;
    let mut capacity = Vec::new();
    let stopped = rt.serve_loop(
        |_| {
            horizons += 1;
            if horizons > 1 {
                return Err(Missing);
            }
            Monotonic.now()?.checked_add(WINDOW).ok_or(Missing)
        },
        |rt, until| {
            let result = serve(rt, until);
            capacity.push(result == Err(Stop::Capacity));
            result
        },
        |_| None,
    );
    // Past capacity: this peer then fails authentication as usual.
    assert_eq!((stopped, capacity), (Stopped::Listener, vec![false]));
    assert_eq!((rt.cookies.len(), rt.completed.len()), (CAP - 1, CAP - 1));
    assert!(!rt.challenges.contains(&digest(0)));
    drop(peer);
}

// Real kernel: nothing listens at the production endpoint on a test host, and
// the service cannot create its own parent directory.
#[test]
fn absent_production_endpoint_is_unavailable() {
    if std::path::Path::new("/run/arxcovo-lookup").exists() {
        return;
    }
    let until = Monotonic.now().unwrap() + 1_000_000_000;
    let mut kernel = NativeKernel::production_candidate().unwrap();
    assert!(kernel.open(Role::Candidate, until).is_err());
    assert!(NativeKernel::production_service().is_err());
    assert!(std::fs::symlink_metadata("/run/arxcovo-lookup").is_err());
}
