//! The production surface over the inert synthetic exchange fixtures, plus
//! real-kernel refusals at the absent production endpoint.
use super::super::native_transport::{Monotonic, NativeKernel};
use super::super::tests::{BIND, CALL, Lab, lab, qualified, reply};
use super::super::{Credentials, Missing, Role, Step};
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

// The audited exchange admits only non-root peers on both ends. Production
// static `arxd` runs as UID 0, so the D2-2 switch must amend this rule under
// review before any owner call site can reach agreement.
#[test]
fn root_on_either_end_refuses_until_the_switch_amends_peer_rules() {
    let root = Credentials {
        pid: 40,
        uid: 0,
        gid: 0,
    };
    let mut local = lab(Role::Candidate);
    local.kernel.socket.local = root;
    assert_eq!(client(&mut local).err(), Some(LookupRefusal::Peer));
    assert!(local.kernel.sent.is_empty());

    let mut peer = lab(Role::Service);
    peer.kernel.socket.peer = root;
    peer.kernel.task.pid = root.pid;
    peer.kernel.task.tgid = root.pid;
    peer.kernel.task.uids = [0; 4];
    peer.kernel.task.gids = [0; 4];
    assert_eq!(service(&mut peer, 120), Err(LookupRefusal::Peer));
    assert!(peer.kernel.sent.is_empty() && peer.challenges.is_empty());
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

#[test]
fn service_loop_serves_in_order_and_stops_at_the_first_refusal() {
    let mut s = lab(Role::Service);
    let mut served = 0u8;
    let refusal = serve_until_refused(
        || Ok(120),
        |horizon| {
            served += 1;
            s.kernel.reset();
            s.kernel.incoming = request(served);
            if served == 3 {
                s.kernel.incoming.push(0);
            }
            let result = s.serve_inner(horizon, qualified, Some(&mut provider(false)));
            if served < 3 {
                let call = Call {
                    challenge: [served; 32],
                    ..CALL
                };
                let mut groups = [0; codec::GROUPS];
                assert!(codec::decode_reply(&s.kernel.sent, call, 5, &mut groups).is_ok());
            }
            result
        },
    );
    assert_eq!(refusal, LookupRefusal::Malformed);
    assert_eq!(served, 3);
    assert_eq!(s.draining.len(), 2);
}

#[test]
fn service_loop_refuses_replay_expiry_and_a_missing_horizon() {
    let mut s = lab(Role::Service);
    let mut served = 0;
    let refusal = serve_until_refused(
        || Ok(120),
        |horizon| {
            served += 1;
            s.kernel.reset();
            s.kernel.incoming = request(9);
            s.serve_inner(horizon, qualified, Some(&mut provider(false)))
        },
    );
    assert_eq!((refusal, served), (LookupRefusal::Stale, 2));
    assert_eq!(s.draining.len(), 1);

    let mut expired = lab(Role::Service);
    assert_eq!(service(&mut expired, 5), Err(LookupRefusal::Expired));
    assert!(expired.kernel.sent.is_empty());

    let refusal = serve_until_refused(|| Err(Missing), |_| unreachable!());
    assert_eq!(refusal, LookupRefusal::Unavailable);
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

#[test]
fn d2_1_service_refuses_unenrolled_before_binding() {
    assert_eq!(run(), LookupRefusal::NotEnrolled);
    assert!(std::fs::symlink_metadata(ENDPOINT).is_err());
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
