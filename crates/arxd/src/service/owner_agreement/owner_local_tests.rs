//! Synthetic byte fixtures and independent expected comparator inputs only.
use super::super::owner_compare::{Agreement, Answers, Lookup, Lookups, Membership, Request};
use super::*;
use Lookup::{ConfirmedAbsent, One};
use Refusal::{Ambiguous, Disagreement, Ineligible, InvalidLogin, MissingLocal, StoredIdsChanged};

const PW: &str = "fixture:x:01000:001001::/home/fixture:/bin/sh\n";
const GR: &str = "base:x:01001:\n";
const SYSTEM: &str = "root:x:0:0:root:/root:/bin/bash\n\
    _apt:*:42:65534:Package Manager:/nonexistent:/usr/sbin/nologin\n\
    daemon::1:1::/usr/sbin:/bin/false\n";
const BIND: Request<'static> = Request::Bind { login: "fixture" };
const BOUND: Request<'static> = Request::Bound {
    login: "fixture",
    identity: "1000",
    primary_gid: 1001,
};
const USER: Passwd<'static> = Passwd {
    login: "fixture",
    uid: 1000,
    primary_gid: 1001,
    shell: b"/bin/sh",
};
const NORMAL: Lookups<'static> = Lookups {
    forward: One(USER),
    reverse_uid: 1000,
    reverse: One(USER),
    primary_lookup_gid: 1001,
    primary: One(Group {
        name: b"base",
        gid: 1001,
    }),
    membership: Membership {
        login: "fixture",
        primary_gid: 1001,
        raw: &[1001],
    },
    sudo: ConfirmedAbsent,
    wheel: ConfirmedAbsent,
};

fn compare(
    request: Request<'_>,
    passwd: &str,
    group: &str,
    candidate: Lookups<'_>,
    host: Lookups<'_>,
) -> Result<Agreement, Refusal> {
    request.login()?;
    with_local_rows(passwd.as_bytes(), group.as_bytes(), |rows| {
        request.prepare(rows)?.compare(Answers { candidate, host })
    })
}

fn refusal(passwd: &str, group: &str, reason: Refusal) {
    for request in [BIND, BOUND] {
        assert_eq!(
            compare(request, passwd, group, NORMAL, NORMAL).err(),
            Some(reason)
        );
    }
}

fn rejects(passwd: &[u8], group: &[u8], reason: Refusal) {
    let result: Result<(), Refusal> =
        with_local_rows(passwd, group, |_| panic!("partial rows exposed"));
    assert_eq!(result, Err(reason));
}

#[test]
fn bind_then_revalidate_with_ordinary_system_rows_in_either_order() {
    let system = format!(
        "{SYSTEM}sync:x:4:65534:sync:/bin:/bin/sync\n\
        machine$::78:8:::\n\
        systemd-network:x:998:998:Network Management:/:/bin/false\n"
    );
    let groups = "root:x:0:\nmail:x:8:daemon,_apt\nnogroup:x:65534:\nsystemd-network:x:998:\n";
    for (p, g) in [
        (format!("{system}{PW}"), format!("{GR}{groups}")),
        (format!("{PW}{system}"), format!("{groups}{GR}")),
    ] {
        let bound = compare(BIND, &p, &g, NORMAL, NORMAL).unwrap();
        assert_eq!(
            (bound.uid, bound.primary_gid, bound.administrative),
            (1000, 1001, false)
        );
        let uid = bound.uid.to_string();
        let request = Request::Bound {
            login: "fixture",
            identity: &uid,
            primary_gid: bound.primary_gid,
        };
        let verified = compare(request, &p, &g, NORMAL, NORMAL).unwrap();
        assert_eq!(
            (verified.uid, verified.primary_gid, verified.administrative),
            (1000, 1001, false)
        );
    }
}

#[test]
fn exact_projection_includes_aliases_all_occurrences_and_empty_lists() {
    let passwd = format!("üser:x:1000:7:Łódź:/home/üser:/bin/Šh\n{PW}{PW}other::7:7:::\n");
    let group = format!("grüp:*:7:üser,fixture,fixture,other\n{GR}base::1001:fixture,üser\n");
    with_local_rows(passwd.as_bytes(), group.as_bytes(), |rows| {
        assert_eq!(rows.passwd.len(), 4);
        assert_eq!(rows.passwd[0].login, "üser");
        assert_eq!(rows.passwd[0].uid, 1000);
        assert_eq!(rows.passwd[0].shell, "/bin/Šh".as_bytes());
        assert!(rows.passwd[1] == USER && rows.passwd[2] == USER);
        assert_eq!(rows.passwd[3].login, "other");
        assert!(rows.passwd[3].shell.is_empty());
        assert_eq!(rows.groups.len(), 3);
        assert_eq!(rows.groups[0].group.name, "grüp".as_bytes());
        assert_eq!(
            rows.groups[0].members,
            ["üser", "fixture", "fixture", "other"]
        );
        assert!(rows.groups[1].members.is_empty());
        assert_eq!(rows.groups[1].group.name, b"base");
        assert_eq!(rows.groups[1].group.gid, 1001);
        assert!(rows.groups[1].group == rows.groups[2].group);
        assert_eq!(rows.groups[2].members, ["fixture", "üser"]);
        Ok(())
    })
    .unwrap();
}

#[test]
fn duplicate_and_numeric_alias_rows_reach_comparison_in_both_orders() {
    for alias in [
        PW,
        "fixture:x:1234:7:::/bin/sh\n",
        "other:x:00001000:1:::/bin/false\n",
    ] {
        refusal(&format!("{alias}{PW}"), GR, Ambiguous);
        refusal(&format!("{PW}{alias}"), GR, Ambiguous);
    }
    for alias in [GR, "base:x:42:\n", "alias:x:0001001:other\n"] {
        refusal(PW, &format!("{alias}{GR}"), Ambiguous);
        refusal(PW, &format!("{GR}{alias}"), Ambiguous);
    }
    refusal(
        PW,
        &format!("{GR}unused:x:42:\nunused2:x:042:\n"),
        Ambiguous,
    );
}

#[test]
fn local_selection_and_owner_eligibility_stay_distinct() {
    refusal(SYSTEM, GR, MissingLocal);
    refusal(PW, "other:x:123:\n", Incomplete);
    for login in ["", "1000", "bad:login"] {
        assert_eq!(
            compare(Request::Bind { login }, "", "", NORMAL, NORMAL).err(),
            Some(InvalidLogin)
        );
    }
    for (uid, gid, shell) in [
        (0, 1001, "/bin/sh"),
        (999, 1001, "/bin/sh"),
        (1000, 0, "/bin/sh"),
        (1000, 1001, ""),
        (1000, 1001, "/usr/sbin/nologin"),
        (1000, 1001, "/bin/false"),
    ] {
        refusal(
            &format!("fixture:x:{uid}:{gid}::/:{shell}\n"),
            GR,
            Ineligible,
        );
    }
    refusal(&PW.replace("/bin/sh", "/bin/bash"), GR, Disagreement);
}

#[test]
fn membership_named_absence_and_stored_drift_have_separate_results() {
    let changed = Lookups {
        membership: Membership {
            raw: &[1001, 45],
            ..NORMAL.membership
        },
        ..NORMAL
    };
    let uncertain = Lookups {
        wheel: Lookup::Unresolved,
        ..NORMAL
    };
    let sudo = Lookups {
        sudo: One(Group {
            name: b"sudo",
            gid: 27,
        }),
        ..NORMAL
    };
    for request in [BIND, BOUND] {
        for (candidate, host) in [(NORMAL, changed), (changed, NORMAL)] {
            assert_eq!(
                compare(request, PW, GR, candidate, host).err(),
                Some(Disagreement)
            );
        }
        assert_eq!(
            compare(request, PW, GR, NORMAL, uncertain).err(),
            Some(Incomplete)
        );
        assert_eq!(
            compare(request, PW, GR, sudo, sudo).err(),
            Some(Disagreement)
        );
        let present = format!("{GR}sudo:x:27:other\n");
        assert_eq!(
            compare(request, PW, &present, NORMAL, NORMAL).err(),
            Some(Disagreement)
        );
        assert!(
            !compare(request, PW, &present, sudo, sudo)
                .unwrap()
                .administrative
        );
    }
    for (identity, primary_gid) in [("01000", 1001), ("1000", 42)] {
        let stale = Request::Bound {
            login: "fixture",
            identity,
            primary_gid,
        };
        assert_eq!(
            compare(stale, PW, GR, NORMAL, NORMAL).err(),
            Some(StoredIdsChanged)
        );
        assert_eq!(
            compare(stale, PW, GR, NORMAL, changed).err(),
            Some(Disagreement)
        );
    }
}

#[test]
fn admin_memberships_preserve_unordered_sets_and_zero() {
    let group = "wheel::10:fixture\nbase:x:1001:fixture\nroot:x:0:other,fixture\nsudo:x:27:fixture,fixture\n";
    let candidate = Lookups {
        membership: Membership {
            raw: &[1001, 0, 10, 27],
            ..NORMAL.membership
        },
        sudo: One(Group {
            name: b"sudo",
            gid: 27,
        }),
        wheel: One(Group {
            name: b"wheel",
            gid: 10,
        }),
        ..NORMAL
    };
    let host = Lookups {
        membership: Membership {
            raw: &[27, 10, 1001, 0, 1001],
            ..NORMAL.membership
        },
        ..candidate
    };
    for request in [BIND, BOUND] {
        assert!(
            compare(request, PW, group, candidate, host)
                .unwrap()
                .administrative
        );
    }
    refusal(PW, &format!("{GR}root:x:0:fixture\n"), Disagreement);
}

#[test]
fn primary_and_each_matching_member_count_before_normalization() {
    let others = "other,".repeat(1025);
    let exact = format!("base:x:1001:{others}{}fixture\n", "fixture,".repeat(1022));
    let over = exact.replace("1001:", "1001:fixture,");
    for request in [BIND, BOUND] {
        assert!(compare(request, PW, &exact, NORMAL, NORMAL).is_ok());
    }
    refusal(PW, &over, Malformed);
    refusal(PW, &format!("{exact}more:x:7:fixture\n"), Malformed);
}

#[test]
fn malformed_or_truncated_input_never_reaches_the_callback() {
    for tail in [
        "\n",
        " \n",
        "# ignored?\n",
        "x:x:2:2::/\n",
        "x:x:2:2::/:sh:extra\n",
        ":x:2:2::/:sh\n",
        "x:x:2:2::/:sh \n",
        "x:x:2:2::/: sh\n",
        "x:\0:2:2::/:sh\n",
        "x:x:2:2:bad\tvalue:/:sh\n",
        "x:x:2:2::/bad\rpath:sh\n",
        "x:x:2:2::/:sh\r\n",
    ] {
        rejects(format!("{PW}{tail}").as_bytes(), GR.as_bytes(), Malformed);
    }
    for tail in [
        "\n",
        "# ignored?\n",
        "g:x:1\n",
        "g:x:1::\n",
        ":x:1:\n",
        "g:x:1:,a\n",
        "g:x:1:a,\n",
        "g:x:1:a,,b\n",
        "g:x:1:a, b\n",
        "g:\0:1:\n",
        "g:x:1:a\r\n",
        "g:x:1:a\0b\n",
        "g:x:1:a:b\n",
        "g:x:1:a\tb\n",
    ] {
        rejects(PW.as_bytes(), format!("{GR}{tail}").as_bytes(), Malformed);
    }
    for bad in ["+nis", "-nis", "#entry", "a,b", " test", "a b", "x\u{85}"] {
        rejects(
            format!("{bad}:x:0:0::/:sh\n").as_bytes(),
            GR.as_bytes(),
            Malformed,
        );
        rejects(PW.as_bytes(), format!("{bad}:x:0:\n").as_bytes(), Malformed);
    }
    for bad in [
        b"".as_slice(),
        PW.trim_end().as_bytes(),
        b"x:x:7:1::/:sh\r",
        b"a\npartial",
    ] {
        rejects(bad, GR.as_bytes(), Incomplete);
    }
    for bad in [
        b"".as_slice(),
        GR.trim_end().as_bytes(),
        b"x:x:1:a\r",
        b"sudo:x:27:fixt",
    ] {
        rejects(PW.as_bytes(), bad, Incomplete);
    }
    rejects(b"other:x:1:2:\xff:/:sh\n", GR.as_bytes(), Malformed);
    rejects(PW.as_bytes(), b"other:x:1:\xf0\x80\n", Malformed);
}

#[test]
fn every_single_byte_truncation_prefix_and_nul_position_fails_closed() {
    for (input, is_passwd) in [
        (PW.as_bytes(), true),
        (b"base:x:1001:fixture\n".as_slice(), false),
    ] {
        let check = |bad: &[u8], error| {
            if is_passwd {
                rejects(bad, GR.as_bytes(), error);
            } else {
                rejects(PW.as_bytes(), bad, error);
            }
        };
        for pos in 0..input.len() {
            check(&input[..pos], Incomplete);
            let mut data = input.to_vec();
            data.insert(pos, 0);
            check(&data, Malformed);
        }
    }
}

#[test]
fn all_id_columns_are_checked_even_outside_the_owner_rows() {
    for bad in [
        "",
        "+1",
        " 1",
        "1 ",
        "-1",
        "0x10",
        "1_0",
        "１",
        "4294967295",
        "4294967296",
        "0004294967296",
        &"9".repeat(20_000),
    ] {
        for (uid, gid) in [(bad, "1"), ("1", bad)] {
            rejects(
                format!("{PW}other:x:{uid}:{gid}::/:sh\n").as_bytes(),
                GR.as_bytes(),
                Malformed,
            );
        }
        rejects(
            PW.as_bytes(),
            format!("{GR}unused:x:{bad}:\n").as_bytes(),
            Malformed,
        );
    }
    with_local_rows(
        b"123:x:04294967294:4294967294:::sh\n",
        b"g::4294967294:123\n",
        |rows| {
            assert_eq!(rows.passwd[0].uid, u32::MAX - 1);
            assert_eq!(rows.passwd[0].primary_gid, u32::MAX - 1);
            assert_eq!(rows.groups[0].group.gid, u32::MAX - 1);
            assert_eq!(rows.groups[0].members, ["123"]);
            Ok(())
        },
    )
    .unwrap();
}

#[test]
fn exact_file_limits_and_group_record_limit_include_lf() {
    let prefix = format!("{PW}reader:x:1002:1002:");
    let suffix = ":/:/bin/sh\n";
    let mut passwd = format!(
        "{prefix}{}{suffix}",
        "x".repeat(MAX_PASSWD_BYTES - prefix.len() - suffix.len())
    );
    assert_eq!(passwd.len(), 1_048_576);
    assert!(compare(BOUND, &passwd, GR, NORMAL, NORMAL).is_ok());
    passwd.insert(prefix.len(), 'x');
    rejects(passwd.as_bytes(), GR.as_bytes(), Malformed);

    let mut group = String::new();
    for id in 0..MAX_GROUP_BYTES / MAX_GROUP_RECORD {
        let start = format!("g{id}:");
        let end = format!(":{id}:\n");
        group.push_str(&start);
        group.push_str(&"x".repeat(MAX_GROUP_RECORD - start.len() - end.len()));
        group.push_str(&end);
    }
    assert_eq!(group.len(), MAX_GROUP_BYTES);
    with_local_rows(PW.as_bytes(), group.as_bytes(), |rows| {
        assert_eq!(rows.groups.len(), MAX_GROUP_BYTES / MAX_GROUP_RECORD);
        Ok(())
    })
    .unwrap();
    let over_record = format!("x{}", &group[..MAX_GROUP_RECORD]);
    rejects(PW.as_bytes(), over_record.as_bytes(), Malformed);

    // Shorten one password field so that appending GR exceeds only the file cap.
    group.replace_range(3..3 + GR.len() - 1, "");
    group.push_str(GR);
    assert_eq!(group.len(), MAX_GROUP_BYTES + 1);
    assert!(
        group
            .split_inclusive('\n')
            .all(|r| r.len() <= MAX_GROUP_RECORD)
    );
    rejects(PW.as_bytes(), group.as_bytes(), Malformed);
}

#[test]
fn row_limits_preserve_duplicates_without_selecting_them() {
    let p = PW.repeat(MAX_ROWS_PER_FILE);
    let g = GR.repeat(MAX_ROWS_PER_FILE);
    with_local_rows(p.as_bytes(), g.as_bytes(), |rows| {
        assert_eq!(rows.passwd.len(), MAX_ROWS_PER_FILE);
        assert_eq!(rows.groups.len(), MAX_ROWS_PER_FILE);
        Ok(())
    })
    .unwrap();
    rejects(format!("{p}{PW}").as_bytes(), GR.as_bytes(), Malformed);
    rejects(PW.as_bytes(), format!("{g}{GR}").as_bytes(), Malformed);
}

#[test]
fn aggregate_member_limit_covers_unrelated_rows_and_repeated_nonowners() {
    let list = "m,".repeat(MAX_MEMBERS_TOTAL / 4 - 1);
    let mut group = GR.to_owned();
    for gid in 1..=4 {
        group.push_str(&format!("g{gid}:x:{gid}:{list}m\n"));
    }
    assert!(compare(BIND, PW, &group, NORMAL, NORMAL).is_ok());
    group.push_str("g5:x:5:m\n");
    rejects(PW.as_bytes(), group.as_bytes(), Malformed);
}

#[test]
fn delimiter_floods_cannot_create_partial_or_excess_fields() {
    let passwd = format!("{}\n", ":".repeat(MAX_PASSWD_BYTES - 1));
    rejects(passwd.as_bytes(), GR.as_bytes(), Malformed);
    let group = format!("g:x:1:{}\n", ",".repeat(MAX_GROUP_RECORD - 7));
    assert_eq!(group.len(), MAX_GROUP_RECORD);
    rejects(PW.as_bytes(), group.as_bytes(), Malformed);
}
