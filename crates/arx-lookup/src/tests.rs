use super::*;

// Kernel format, as Linux 6.x prints these fields.
fn status(uid: &str, gid: &str, groups: &str, nnp: &str, caps: [&str; 5]) -> String {
    format!(
        "Name:\tarx-lookup\nUmask:\t0000\nState:\tS (sleeping)\nTgid:\t412\nPid:\t412\n\
         Uid:\t{uid}\nGid:\t{gid}\nFDSize:\t64\nGroups:\t{groups}\nNoNewPrivs:\t{nnp}\n\
         Seccomp:\t0\nCapInh:\t{}\nCapPrm:\t{}\nCapEff:\t{}\nCapBnd:\t{}\nCapAmb:\t{}\n",
        caps[0], caps[1], caps[2], caps[3], caps[4]
    )
}

const ZERO: &str = "0000000000000000";
const NONE: [&str; 5] = [ZERO; 5];

// Linux 6.x prints an empty group list as one space.
fn admitted() -> String {
    status("982\t982\t982\t982", "982\t982\t982\t982", " ", "1", NONE)
}

fn facts(text: &str) -> Facts {
    parse(text.as_bytes()).unwrap()
}

#[test]
fn admits_only_the_unprivileged_static_system_identity() {
    let f = facts(&admitted());
    assert_eq!(f.uids, [982; 4]);
    assert_eq!(f.gids, [982; 4]);
    assert!(f.groups.is_empty() && f.no_new_privs);
    assert_eq!(f.capabilities, [0; 5]);
    assert_eq!(check(&f), Ok(982));

    let primary = status(
        "982\t982\t982\t982",
        "982\t982\t982\t982",
        "982 ",
        "1",
        NONE,
    );
    assert_eq!(check(&facts(&primary)), Ok(982));
    for uid in [1, SYSTEM_MAX] {
        let mut f = facts(&admitted());
        f.uids = [uid; 4];
        f.gids = [uid; 4];
        assert_eq!(check(&f), Ok(uid));
    }
}

#[test]
fn refuses_root_and_any_zero_id() {
    for index in 0..4 {
        let mut uids = facts(&admitted());
        uids.uids[index] = 0;
        assert_eq!(check(&uids), Err(Refusal::Root));
        let mut gids = facts(&admitted());
        gids.gids[index] = 0;
        assert_eq!(check(&gids), Err(Refusal::Root));
    }
    let mut root = facts(&admitted());
    root.uids = [0; 4];
    root.gids = [0; 4];
    assert_eq!(check(&root), Err(Refusal::Root));
    let mut wheel = facts(&admitted());
    wheel.groups = vec![982, 0];
    assert_eq!(check(&wheel), Err(Refusal::Root));
}

#[test]
fn refuses_mixed_real_effective_saved_or_filesystem_ids() {
    for index in 0..4 {
        let mut f = facts(&admitted());
        f.uids[index] = 983;
        assert_eq!(check(&f), Err(Refusal::Mixed));
        let mut f = facts(&admitted());
        f.gids[index] = 983;
        assert_eq!(check(&f), Err(Refusal::Mixed));
    }
    let mut f = facts(&admitted());
    f.gids = [983; 4];
    assert_eq!(check(&f), Err(Refusal::Mixed));
}

#[test]
fn refuses_dynamic_user_and_non_system_ranges() {
    for uid in [61_184, 62_000, 65_519] {
        let mut f = facts(&admitted());
        f.uids = [uid; 4];
        f.gids = [uid; 4];
        assert_eq!(check(&f), Err(Refusal::Dynamic), "{uid}");
    }
    for uid in [
        SYSTEM_MAX + 1,
        1000,
        61_183,
        65_520,
        65_534,
        524_288,
        u32::MAX,
    ] {
        let mut f = facts(&admitted());
        f.uids = [uid; 4];
        f.gids = [uid; 4];
        assert_eq!(check(&f), Err(Refusal::NotSystem), "{uid}");
    }
}

#[test]
fn refuses_supplementary_groups() {
    for groups in [vec![983], vec![982, 983], vec![982, 982], vec![983, 982]] {
        let mut f = facts(&admitted());
        f.groups = groups;
        assert_eq!(check(&f), Err(Refusal::Groups));
    }
}

#[test]
fn refuses_any_capability_in_any_set() {
    for set in 0..5 {
        for bit in [0, 6, 7, 21, 40, 63] {
            let mut f = facts(&admitted());
            f.capabilities[set] = 1 << bit;
            assert_eq!(check(&f), Err(Refusal::Capabilities), "{set}:{bit}");
        }
    }
    // A default root bounding set as the kernel prints it.
    let mut caps = NONE;
    caps[3] = "000001ffffffffff";
    let text = status("982\t982\t982\t982", "982\t982\t982\t982", "", "1", caps);
    assert_eq!(check(&facts(&text)), Err(Refusal::Capabilities));
}

#[test]
fn refuses_without_no_new_privileges() {
    let text = status("982\t982\t982\t982", "982\t982\t982\t982", "", "0", NONE);
    assert_eq!(check(&facts(&text)), Err(Refusal::NoNewPrivileges));
}

#[test]
fn parse_requires_each_field_once_in_kernel_format() {
    let good = admitted();
    for key in KEYS {
        let line = good
            .lines()
            .find(|l| l.starts_with(&format!("{key}:")))
            .unwrap();
        let missing = good.replace(&format!("{line}\n"), "");
        assert_eq!(parse(missing.as_bytes()), Err(Refusal::Status), "{key}");
        let twice = format!("{good}{line}\n");
        assert_eq!(parse(twice.as_bytes()), Err(Refusal::Status), "{key}");
        let spaced = good.replace(&format!("{key}:\t"), &format!("{key}: "));
        assert_eq!(parse(spaced.as_bytes()), Err(Refusal::Status), "{key}");
    }
    for (from, to) in [
        ("Uid:\t982\t982\t982\t982", "Uid:\t982\t982\t982"),
        ("Uid:\t982\t982\t982\t982", "Uid:\t982\t982\t982\t982\t982"),
        ("Uid:\t982\t982\t982\t982", "Uid:\t982\t982\t982\t+982"),
        (
            "Uid:\t982\t982\t982\t982",
            "Uid:\t982\t982\t982\t4294967296",
        ),
        ("Uid:\t982\t982\t982\t982", "Uid:\t982 982 982 982"),
        ("Gid:\t982\t982\t982\t982", "Gid:\t982\t982\t982\t"),
        ("Groups:\t \n", "Groups:\t982\n"),
        ("Groups:\t \n", "Groups:\t982  \n"),
        ("Groups:\t \n", "Groups:\t 982 \n"),
        ("Groups:\t \n", "Groups:\t982 983\n"),
        ("Groups:\t \n", "Groups:\t982  983 \n"),
        ("Groups:\t \n", "Groups:\t982\t983 \n"),
        ("Groups:\t \n", "Groups:\tx \n"),
        ("Groups:\t \n", "Groups:\t  \n"),
        ("Groups:\t \n", "Groups:\t\t\n"),
        ("Groups:\t \n", "Groups:\t \r\n"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t2"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t"),
        ("CapEff:\t0000000000000000", "CapEff:\t000000000000000"),
        ("CapEff:\t0000000000000000", "CapEff:\t000000000000000g"),
        ("CapEff:\t0000000000000000", "CapEff:\t00000000000000000"),
        ("Name:\tarx-lookup", "Name arx-lookup"),
        ("Name:\tarx-lookup", "Name:\tarx-lookup\u{e9}"),
    ] {
        assert_eq!(good.matches(from).count(), 1, "{from}");
        let bad = good.replace(from, to);
        assert_eq!(parse(bad.as_bytes()), Err(Refusal::Status), "{to}");
    }
}

#[test]
fn parse_accepts_each_kernel_group_list_form() {
    for (groups, expected) in [
        (" ", Vec::<u32>::new()),
        ("", vec![]),
        ("982 ", vec![982]),
        ("4 24 982 ", vec![4, 24, 982]),
    ] {
        let text = status(
            "982\t982\t982\t982",
            "982\t982\t982\t982",
            groups,
            "1",
            NONE,
        );
        assert_eq!(facts(&text).groups, expected, "{groups:?}");
    }
    // Linux 6.x `ngroups == 0`, through the whole entry check.
    assert_eq!(check(&facts(&admitted())), Ok(982));
}

#[test]
fn parse_requires_the_final_newline() {
    let good = admitted();
    assert!(good.ends_with("CapAmb:\t0000000000000000\n"));
    let cut = good.strip_suffix('\n').unwrap();
    assert_eq!(parse(cut.as_bytes()), Err(Refusal::Status));
    let crlf = format!("{cut}\r\n");
    assert_eq!(parse(crlf.as_bytes()), Err(Refusal::Status));
    let blank = format!("{good}\n");
    assert_eq!(parse(blank.as_bytes()), Err(Refusal::Status));
    assert_eq!(parse(b"\n"), Err(Refusal::Status));
}

/// The running kernel's own `/proc/self/status` parses, and its IDs agree
/// with the owner of `/proc/self`.
#[cfg(target_os = "linux")]
#[test]
fn parse_accepts_this_kernels_own_status() {
    use std::os::unix::fs::MetadataExt;
    let bytes = std::fs::read("/proc/self/status").unwrap();
    assert!(bytes.len() <= STATUS_LIMIT);
    let f = parse(&bytes).unwrap();
    let proc_self = std::fs::metadata("/proc/self").unwrap();
    assert_eq!(f.uids[1], proc_self.uid());
    assert_eq!(f.gids[1], proc_self.gid());
}

#[test]
fn parse_bounds_input_size() {
    let good = admitted();
    let pad = STATUS_LIMIT - good.len();
    let at_limit = format!("{good}{}", "x:\n".repeat(pad / 3));
    assert!(at_limit.len() <= STATUS_LIMIT);
    assert!(parse(at_limit.as_bytes()).is_ok());
    let over = format!("{good}x:{}\n", "y".repeat(STATUS_LIMIT));
    assert_eq!(parse(over.as_bytes()), Err(Refusal::Status));
    assert_eq!(parse(b""), Err(Refusal::Status));
}

#[test]
fn refusal_statuses_and_labels_are_distinct_and_fixed() {
    let all = [
        Refusal::Platform,
        Refusal::Libc,
        Refusal::Status,
        Refusal::Root,
        Refusal::Mixed,
        Refusal::Dynamic,
        Refusal::NotSystem,
        Refusal::Groups,
        Refusal::Capabilities,
        Refusal::NoNewPrivileges,
    ];
    let statuses: Vec<u8> = all.iter().map(|r| r.status()).collect();
    assert_eq!(statuses, (64..=73).collect::<Vec<_>>());
    let labels: std::collections::BTreeSet<_> = all.iter().map(|r| r.label()).collect();
    assert_eq!(labels.len(), all.len());
    assert!(
        labels
            .iter()
            .all(|l| l.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
    );
}

#[test]
fn installed_path_matches_the_packaged_unit() {
    let unit = include_str!("../../../packaging/linux/arx-lookup.service");
    assert_eq!(
        unit.lines()
            .filter(|l| l.starts_with("ExecStart="))
            .collect::<Vec<_>>(),
        [format!("ExecStart={BINARY}")]
    );
}

#[test]
fn readiness_accepts_only_unset_or_the_fixed_system_notify_socket() {
    assert_eq!(readiness(None), Some(Readiness::Unmanaged));
    assert_eq!(
        readiness(Some(b"/run/systemd/notify")),
        Some(Readiness::Notify)
    );
    for bad in [
        &b""[..],
        b"@/run/systemd/notify",
        b"@arx",
        b"run/systemd/notify",
        b"/run/systemd/notify/",
        b"/run/systemd/notify\0",
        b"/run/systemd//notify",
        b"/run/user/1000/systemd/notify",
        b"/tmp/notify",
        b"vsock:2:9999",
    ] {
        assert_eq!(readiness(Some(bad)), None, "{}", bad.escape_ascii());
    }
    assert_eq!(READY, b"READY=1");
}
