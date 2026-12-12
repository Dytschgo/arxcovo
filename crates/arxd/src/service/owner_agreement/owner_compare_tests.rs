//! Synthetic data for the pure comparator. No NSS, transport or custody claims.
use super::*;
use Lookup::{Ambiguous, ConfirmedAbsent as Absent, One, Unresolved};
use Refusal::*;

const LOGIN: &str = "fixture";
const P: Passwd<'static> = Passwd {
    login: LOGIN,
    uid: 1000,
    primary_gid: 1001,
    shell: b"/bin/sh",
};
const BIND: Request<'static> = Request::Bind { login: LOGIN };
const BOUND: Request<'static> = Request::Bound {
    login: LOGIN,
    identity: "1000",
    primary_gid: 1001,
};
const BASE: Group<'static> = Group {
    name: b"base",
    gid: 1001,
};
const SUDO: Group<'static> = Group {
    name: b"sudo",
    gid: 27,
};
const WHEEL: Group<'static> = Group {
    name: b"wheel",
    gid: 10,
};
const ZERO: Group<'static> = Group {
    name: b"root",
    gid: 0,
};
const EXTRA: Group<'static> = Group {
    name: b"extra",
    gid: 42,
};
const PRIMARY: GroupRow<'static> = GroupRow {
    group: BASE,
    members: &[],
};
const NORMAL: Lookups<'static> = Lookups {
    forward: One(P),
    reverse_uid: P.uid,
    reverse: One(P),
    primary_lookup_gid: BASE.gid,
    primary: One(BASE),
    membership: Membership {
        login: LOGIN,
        primary_gid: BASE.gid,
        raw: &[1001],
    },
    sudo: Absent,
    wheel: Absent,
};

fn local<'a>(
    request: Request<'a>,
    passwd: &'a [Passwd<'a>],
    groups: &'a [GroupRow<'a>],
) -> Result<Prepared<'a>, Refusal> {
    request.prepare(LocalRows { passwd, groups })
}

fn check(
    request: Request<'_>,
    candidate: Lookups<'_>,
    host: Lookups<'_>,
) -> Result<Agreement, Refusal> {
    local(request, &[P], &[PRIMARY])?.compare(Answers { candidate, host })
}

fn both_roles(changed: Lookups<'_>, reason: Refusal) {
    for request in [BIND, BOUND] {
        assert_eq!(check(request, changed, NORMAL).err(), Some(reason));
        assert_eq!(check(request, NORMAL, changed).err(), Some(reason));
    }
}

fn with_groups(raw: &[u32]) -> Lookups<'_> {
    Lookups {
        membership: Membership {
            raw,
            ..NORMAL.membership
        },
        ..NORMAL
    }
}

fn same(rows: &[GroupRow<'_>], answer: Lookups<'_>) -> Result<Agreement, Refusal> {
    local(BOUND, &[P], rows)?.compare(Answers {
        candidate: answer,
        host: answer,
    })
}

#[test]
fn bind_and_bound_require_three_answers_and_return_only_compared_facts() {
    for request in [BIND, BOUND] {
        let prepared = local(request, &[P], &[PRIMARY]).unwrap();
        assert_eq!(prepared.local_ids(), (P.uid, BASE.gid));
        let ok = prepared
            .compare(Answers {
                candidate: NORMAL,
                host: NORMAL,
            })
            .unwrap();
        assert!(ok.uid == P.uid && ok.primary_gid == BASE.gid && !ok.administrative);
    }
}

#[test]
fn login_rules_match_config_and_are_byte_bounded() {
    for login in [
        "",
        "123",
        "a:b",
        "a\0b",
        "a\nb",
        "a\u{85}",
        &"é".repeat(129),
    ] {
        assert_eq!(Request::Bind { login }.login().err(), Some(InvalidLogin));
        let bound = Request::Bound {
            login,
            identity: "1000",
            primary_gid: 1001,
        };
        assert_eq!(local(bound, &[P], &[PRIMARY]).err(), Some(InvalidLogin));
    }
    for login in ["a1", &"é".repeat(128)] {
        assert!(Request::Bind { login }.login().is_ok());
    }
    let other = Request::Bound {
        login: "other",
        identity: "1000",
        primary_gid: 1001,
    };
    assert_eq!(local(other, &[P], &[PRIMARY]).err(), Some(MissingLocal));
}

#[test]
fn local_selection_requires_unique_name_and_numeric_uid_including_exact_duplicates() {
    assert_eq!(local(BIND, &[], &[PRIMARY]).err(), Some(MissingLocal));
    for duplicate in [
        P,
        Passwd { uid: 1002, ..P },
        Passwd {
            login: "alias",
            ..P
        },
    ] {
        assert_eq!(
            local(BIND, &[duplicate, P], &[PRIMARY]).err(),
            Some(Refusal::Ambiguous)
        );
    }
    let unrelated = Passwd {
        login: "other",
        uid: 1002,
        ..P
    };
    assert!(local(BIND, &[unrelated, P], &[PRIMARY]).is_ok());
}

#[test]
fn local_group_indexes_refuse_missing_primary_duplicate_names_gids_and_rows() {
    assert_eq!(local(BIND, &[P], &[]).err(), Some(Incomplete));
    for group in [
        BASE,
        Group { gid: 19, ..BASE },
        Group {
            name: b"alias",
            ..BASE
        },
    ] {
        let duplicate = GroupRow {
            group,
            members: &[],
        };
        assert_eq!(
            local(BIND, &[P], &[PRIMARY, duplicate]).err(),
            Some(Refusal::Ambiguous)
        );
    }
    for group in [SUDO, WHEEL, EXTRA, ZERO] {
        let row = GroupRow {
            group,
            members: &[],
        };
        let alias = GroupRow {
            group: Group {
                name: b"alias",
                ..group
            },
            members: &[],
        };
        assert_eq!(
            local(BIND, &[P], &[PRIMARY, row, alias]).err(),
            Some(Refusal::Ambiguous)
        );
    }
}

#[test]
fn root_system_sentinel_ids_and_disabled_or_broken_shells_refused() {
    for uid in [0, 999, u32::MAX] {
        assert_eq!(
            local(BIND, &[Passwd { uid, ..P }], &[PRIMARY]).err(),
            Some(Ineligible)
        );
    }
    for primary_gid in [0, u32::MAX] {
        assert_eq!(
            local(BIND, &[Passwd { primary_gid, ..P }], &[PRIMARY]).err(),
            Some(Ineligible)
        );
    }
    for shell in [
        b"".as_slice(),
        b"/sbin/nologin",
        b"/bin/false",
        b"\0",
        b"sh\n",
        b"sh:x",
    ] {
        let bad = Passwd { shell, ..P };
        assert_eq!(local(BIND, &[bad], &[PRIMARY]).err(), Some(Ineligible));
        both_roles(
            Lookups {
                forward: One(bad),
                reverse: One(bad),
                ..NORMAL
            },
            Ineligible,
        );
    }
    let upper = Passwd {
        uid: u32::MAX - 1,
        ..P
    };
    let answer = Lookups {
        forward: One(upper),
        reverse: One(upper),
        reverse_uid: upper.uid,
        ..NORMAL
    };
    assert!(
        local(BIND, &[upper], &[PRIMARY])
            .unwrap()
            .compare(Answers {
                candidate: answer,
                host: answer
            })
            .is_ok()
    );
}

#[test]
fn each_direction_must_match_exactly_even_for_two_usable_shells() {
    for changed in [
        Passwd {
            login: "alias",
            ..P
        },
        Passwd { uid: 1002, ..P },
        Passwd {
            primary_gid: 1002,
            ..P
        },
        Passwd {
            shell: b"/bin/bash",
            ..P
        },
    ] {
        both_roles(
            Lookups {
                reverse: One(changed),
                ..NORMAL
            },
            Disagreement,
        );
        both_roles(
            Lookups {
                forward: One(changed),
                reverse_uid: changed.uid,
                primary_lookup_gid: changed.primary_gid,
                membership: Membership {
                    primary_gid: changed.primary_gid,
                    ..NORMAL.membership
                },
                ..NORMAL
            },
            Disagreement,
        );
    }
}

#[test]
fn internally_valid_drift_is_a_comparison_refusal_even_when_both_libcs_agree() {
    let new_uid = Passwd { uid: 1002, ..P };
    let new_gid = Passwd {
        primary_gid: 1002,
        ..P
    };
    let new_shell = Passwd {
        shell: b"/bin/bash",
        ..P
    };
    for changed in [
        Lookups {
            forward: One(new_uid),
            reverse: One(new_uid),
            reverse_uid: 1002,
            ..NORMAL
        },
        Lookups {
            forward: One(new_gid),
            reverse: One(new_gid),
            primary_lookup_gid: 1002,
            primary: One(Group { gid: 1002, ..BASE }),
            membership: Membership {
                primary_gid: 1002,
                raw: &[1002],
                ..NORMAL.membership
            },
            ..NORMAL
        },
        Lookups {
            forward: One(new_shell),
            reverse: One(new_shell),
            ..NORMAL
        },
        Lookups {
            primary: One(Group {
                name: b"renamed",
                ..BASE
            }),
            ..NORMAL
        },
        with_groups(&[1001, 42]),
        with_groups(&[1001, 0]),
        Lookups {
            sudo: One(SUDO),
            ..NORMAL
        },
        Lookups {
            wheel: One(WHEEL),
            ..NORMAL
        },
    ] {
        assert!(changed.validate(LOGIN).is_ok());
        both_roles(changed, Disagreement);
        assert_eq!(check(BOUND, changed, changed).err(), Some(Disagreement));
    }
}

#[test]
fn actual_lookup_keys_and_primary_answers_are_checked_independently_of_group_set() {
    for bad in [
        Lookups {
            reverse_uid: 1002,
            ..NORMAL
        },
        Lookups {
            primary_lookup_gid: 1002,
            ..NORMAL
        },
        Lookups {
            primary: One(EXTRA),
            ..NORMAL
        },
        Lookups {
            membership: Membership {
                login: "alias",
                ..NORMAL.membership
            },
            ..NORMAL
        },
        Lookups {
            membership: Membership {
                primary_gid: 42,
                ..NORMAL.membership
            },
            ..NORMAL
        },
    ] {
        both_roles(bad, Malformed);
    }
    let changed = Passwd {
        primary_gid: 42,
        ..P
    };
    // Both IDs appear, but a provider used the local GID instead of its own.
    both_roles(
        Lookups {
            forward: One(changed),
            reverse: One(changed),
            primary: One(EXTRA),
            primary_lookup_gid: 42,
            ..with_groups(&[1001, 42])
        },
        Malformed,
    );
}

#[test]
fn unknown_or_ambiguous_lookup_is_never_a_confirmed_negative() {
    for (status, why) in [
        (Absent, Incomplete),
        (Unresolved, Incomplete),
        (Ambiguous, Refusal::Ambiguous),
    ] {
        both_roles(
            Lookups {
                forward: status,
                ..NORMAL
            },
            why,
        );
        both_roles(
            Lookups {
                reverse: status,
                ..NORMAL
            },
            why,
        );
    }
    both_roles(
        Lookups {
            primary: Absent,
            ..NORMAL
        },
        Incomplete,
    );
    for (status, why) in [(Unresolved, Incomplete), (Ambiguous, Refusal::Ambiguous)] {
        both_roles(
            Lookups {
                primary: status,
                ..NORMAL
            },
            why,
        );
        both_roles(
            Lookups {
                sudo: status,
                ..NORMAL
            },
            why,
        );
        both_roles(
            Lookups {
                wheel: status,
                ..NORMAL
            },
            why,
        );
    }
}

#[test]
fn mappings_must_be_named_correctly_and_cannot_alias_primary_or_each_other() {
    for bad in [
        Lookups {
            sudo: One(WHEEL),
            ..NORMAL
        },
        Lookups {
            wheel: One(SUDO),
            ..NORMAL
        },
        Lookups {
            sudo: One(Group {
                gid: u32::MAX,
                ..SUDO
            }),
            ..NORMAL
        },
        Lookups {
            wheel: One(Group {
                gid: u32::MAX,
                ..WHEEL
            }),
            ..NORMAL
        },
    ] {
        both_roles(bad, Malformed);
    }
    for bad in [
        Lookups {
            sudo: One(Group {
                gid: BASE.gid,
                ..SUDO
            }),
            ..NORMAL
        },
        Lookups {
            wheel: One(Group {
                gid: BASE.gid,
                ..WHEEL
            }),
            ..NORMAL
        },
        Lookups {
            primary: One(Group {
                name: b"sudo",
                ..BASE
            }),
            ..NORMAL
        },
        Lookups {
            primary: One(Group {
                name: b"wheel",
                ..BASE
            }),
            wheel: One(WHEEL),
            ..NORMAL
        },
        Lookups {
            sudo: One(SUDO),
            wheel: One(Group {
                gid: SUDO.gid,
                ..WHEEL
            }),
            ..NORMAL
        },
    ] {
        both_roles(bad, Refusal::Ambiguous);
    }
    for name in [b"".as_slice(), b"a:b", b"a\nb", b"a\0b", b"a,b"] {
        let group = Group { name, ..BASE };
        both_roles(
            Lookups {
                primary: One(group),
                ..NORMAL
            },
            Malformed,
        );
        assert_eq!(
            local(
                BIND,
                &[P],
                &[GroupRow {
                    group,
                    members: &[]
                }]
            )
            .err(),
            Some(Malformed)
        );
    }
}

#[test]
fn membership_checks_raw_limits_and_primary_before_set_normalization() {
    both_roles(with_groups(&[]), Malformed);
    both_roles(with_groups(&[42, 42]), Incomplete);
    both_roles(with_groups(&[1001, u32::MAX]), Malformed);
    let repeated = [1001; 1025];
    for (candidate, host) in [
        (NORMAL, with_groups(&repeated[..1024])),
        (with_groups(&repeated[..1024]), NORMAL),
    ] {
        assert!(check(BOUND, candidate, host).is_ok());
    }
    both_roles(with_groups(&repeated), Malformed);

    let members = [LOGIN; 1024];
    let exact = GroupRow {
        group: BASE,
        members: &members[..1023],
    };
    assert!(same(&[exact], NORMAL).is_ok());
    let over = GroupRow {
        group: BASE,
        members: &members,
    };
    assert_eq!(same(&[over], NORMAL).err(), Some(Malformed));
}

#[test]
fn only_membership_order_and_duplicates_are_ignored() {
    let rows = [
        PRIMARY,
        GroupRow {
            group: EXTRA,
            members: &["other", LOGIN, LOGIN],
        },
    ];
    let candidate = with_groups(&[42, 1001]);
    let host = with_groups(&[1001, 42, 1001]);
    let ok = local(BOUND, &[P], &rows)
        .unwrap()
        .compare(Answers { candidate, host })
        .unwrap();
    assert!(!ok.administrative);
    assert_eq!(same(&rows, NORMAL).err(), Some(Disagreement));
}

#[test]
fn permitted_sudo_wheel_and_supplementary_zero_classify_without_refusal() {
    for group in [SUDO, WHEEL, ZERO] {
        let mapping = Lookups {
            sudo: if group == SUDO { One(SUDO) } else { Absent },
            wheel: if group == WHEEL { One(WHEEL) } else { Absent },
            ..NORMAL
        };
        let nonmember = GroupRow {
            group,
            members: &["other"],
        };
        assert!(!same(&[PRIMARY, nonmember], mapping).unwrap().administrative);
        let raw = [group.gid, 1001];
        let answer = Lookups {
            membership: with_groups(&raw).membership,
            ..mapping
        };
        let member = GroupRow {
            group,
            members: &[LOGIN],
        };
        assert!(same(&[PRIMARY, member], answer).unwrap().administrative);
    }
}

#[test]
fn primary_group_can_itself_be_sudo_or_wheel() {
    for name in [b"sudo".as_slice(), b"wheel"] {
        let group = Group { name, ..BASE };
        let answer = Lookups {
            primary: One(group),
            sudo: if name == b"sudo" { One(group) } else { Absent },
            wheel: if name == b"wheel" { One(group) } else { Absent },
            ..NORMAL
        };
        assert!(
            same(
                &[GroupRow {
                    group,
                    members: &[]
                }],
                answer
            )
            .unwrap()
            .administrative
        );
    }
}

#[test]
fn unchanged_admin_bit_cannot_mask_mapping_membership_or_zero_drift() {
    let rows = [
        PRIMARY,
        GroupRow {
            group: SUDO,
            members: &[LOGIN],
        },
        GroupRow {
            group: WHEEL,
            members: &[LOGIN],
        },
    ];
    let candidate = Lookups {
        sudo: One(SUDO),
        wheel: One(WHEEL),
        ..with_groups(&[27, 10, 1001])
    };
    assert!(same(&rows, candidate).unwrap().administrative);
    for host in [
        Lookups {
            sudo: Absent,
            ..candidate
        },
        Lookups {
            wheel: Absent,
            ..candidate
        },
        Lookups {
            sudo: One(Group { gid: 33, ..SUDO }),
            ..candidate
        },
        Lookups {
            wheel: One(Group { gid: 34, ..WHEEL }),
            ..candidate
        },
        Lookups {
            membership: with_groups(&[27, 1001]).membership,
            ..candidate
        },
        Lookups {
            membership: with_groups(&[27, 1001, 10, 0]).membership,
            ..candidate
        },
    ] {
        assert!(host.validate(LOGIN).is_ok());
        assert_eq!(
            local(BOUND, &[P], &rows)
                .unwrap()
                .compare(Answers { candidate, host })
                .err(),
            Some(Disagreement)
        );
    }
}

#[test]
fn stored_uid_and_primary_gid_are_checked_only_after_live_view_agreement() {
    for (identity, primary_gid) in [
        ("1002", 1001),
        ("01000", 1001),
        ("+1000", 1001),
        ("1000", 42),
    ] {
        let request = Request::Bound {
            login: LOGIN,
            identity,
            primary_gid,
        };
        assert_eq!(check(request, NORMAL, NORMAL).err(), Some(StoredIdsChanged));
        assert_eq!(
            check(request, NORMAL, with_groups(&[42, 1001])).err(),
            Some(Disagreement)
        );
    }
}
