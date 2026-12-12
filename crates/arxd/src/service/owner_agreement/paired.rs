//! Cross-module data checks. No live NSS dispatch or authentication.
use super::super::super::owner_compare::Agreement;
use super::super::super::owner_local::with_local_rows;
use super::*;

pub(in super::super::super) const PASSWD: &[u8] = b"fixture:x:1061:1072::/nonexistent:/bin/sh\n";
pub(in super::super::super) const GROUPS: &[u8] =
    b"base:x:1072:\nalternate:x:1073:\nextra:x:1074:fixture\nsudo:x:27:\n";
const BIND: Request<'static> = Request::Bind { login: LOGIN };

pub(in super::super::super) fn provider(changed: bool) -> Fixture {
    let primary = if changed {
        Group {
            name: b"alternate",
            gid: 1073,
        }
    } else {
        BASE
    };
    let forward = Passwd {
        primary_gid: primary.gid,
        ..USER
    };
    Fixture {
        forward,
        reverse: forward,
        primary: Some(primary),
        sudo: Some(SUDO),
        raw: if changed {
            &[1073, 1074]
        } else {
            &[1072, 1074]
        },
        ..Fixture::default()
    }
}

pub(in super::super::super) fn checked(f: &mut Fixture) -> Records {
    let mut evidence = Evidence::qualified();
    let gid = f.forward.primary_gid;
    let records = collect(LOGIN, f, &mut evidence).expect("complete synthetic input");
    assert_eq!(evidence.negatives, [b"wheel".to_vec()]);
    assert_eq!((evidence.live_checks, evidence.final_checks), (6, 1));
    assert_eq!(
        std::mem::take(&mut f.calls),
        [
            Call::Forward(LOGIN.as_bytes().to_vec()),
            Call::Reverse(USER.uid),
            Call::Primary(gid),
            Call::Membership(LOGIN.as_bytes().to_vec(), gid),
            Call::Named(b"sudo".to_vec()),
            Call::Named(b"wheel".to_vec())
        ]
    );
    records
}

fn decide(
    request: Request<'_>,
    groups: &[u8],
    candidate: &mut Fixture,
    host: &mut Fixture,
) -> Result<Agreement, Refusal> {
    assert_eq!(request.login()?, LOGIN);
    with_local_rows(PASSWD, groups, |rows| {
        let local = request.prepare(rows)?;
        assert_eq!(local.local_ids(), (USER.uid, BASE.gid));
        let c = checked(candidate);
        let h = checked(host);
        local.compare(Answers {
            candidate: c.lookups(),
            host: h.lookups(),
        })
    })
}

#[test]
fn matching_control_then_primary_change_declines_fresh_and_prior_at_comparison() {
    let mut c = provider(false);
    let mut h = provider(false);
    let a = decide(BIND, GROUPS, &mut c, &mut h).unwrap();
    assert_eq!(
        (a.uid, a.primary_gid, a.administrative),
        (1061, 1072, false)
    );
    let stored = a.uid.to_string();
    let bound = Request::Bound {
        login: LOGIN,
        identity: &stored,
        primary_gid: a.primary_gid,
    };
    let b = decide(bound, GROUPS, &mut c, &mut h).unwrap();
    assert_eq!((a.uid, a.primary_gid), (b.uid, b.primary_gid));
    let mut changed = provider(true);
    for req in [BIND, bound] {
        assert_eq!(
            decide(req, GROUPS, &mut c, &mut changed).err(),
            Some(Refusal::Disagreement)
        );
    }
}

#[test]
fn supplementary_drift_alone_declines_even_with_same_admin_class() {
    let mut h = provider(false);
    h.raw = &[1072];
    assert_eq!(
        decide(BIND, GROUPS, &mut provider(false), &mut h).err(),
        Some(Refusal::Disagreement)
    );
}

#[test]
fn local_tail_is_rejected_before_either_provider() {
    let mut c = provider(false);
    let mut h = provider(false);
    c.fail = Some(1);
    h.fail = Some(1);
    let broken = [GROUPS, b"alias:x:1072:\n"].concat();
    assert_eq!(
        decide(BIND, &broken, &mut c, &mut h).err(),
        Some(Refusal::Ambiguous)
    );
    assert!(c.calls.is_empty() && h.calls.is_empty());
}

#[test]
fn order_and_repeated_primary_do_not_change_valid_agreement() {
    let mut h = provider(false);
    h.raw = &[1074, 1072, 1072];
    let a = decide(BIND, GROUPS, &mut provider(false), &mut h).unwrap();
    assert_eq!(
        (a.uid, a.primary_gid, a.administrative),
        (1061, 1072, false)
    );
}
