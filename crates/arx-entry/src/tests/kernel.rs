//! Kernel grounding: credentials, the descriptor inventory, pinned files, the
//! cgroup, `JOURNAL_STREAM`, PSI and `MEMORY_PRESSURE_*`, and the clock.

use super::mock::{File, StdFd};
use super::{
    Fixture, JOURNAL_DEV, JOURNAL_INO_1, JOURNAL_INO_2, UNIT_CGROUP, accepts, journal, refuses, s,
    stat,
};
use crate::Token;
use crate::host::{AF_UNIX, SOCK_STREAM, Stat};
use crate::refuse::Refuse;
use std::string::String;
use std::vec::Vec;

fn both_roles() -> [Fixture; 2] {
    [Fixture::role1(), Fixture::role2()]
}

fn not_a_socket() -> StdFd {
    StdFd {
        stat: Ok(Stat {
            dev: 8,
            ino: 3,
            mode: 0o100_644,
            uid: 0,
            gid: 0,
        }),
        sock: None,
        peer: None,
    }
}

#[test]
fn credentials_require_root_and_a_real_pid() {
    for mut f in both_roles() {
        f.w.uid = 1000;
        refuses(f, Refuse::NotRoot);
    }
    for mut f in both_roles() {
        f.w.euid = 1000;
        refuses(f, Refuse::NotRoot);
    }
    for mut f in both_roles() {
        f.w.pid = 1;
        f.set("SYSTEMD_EXEC_PID", "1");
        refuses(f, Refuse::Pid);
    }
}

#[test]
fn inherited_descriptors_refuse() {
    for fd in [3, 4, 9, 40] {
        for mut f in both_roles() {
            f.w.inherited.push(fd);
            refuses(f, Refuse::FdInventory);
        }
    }
}

#[test]
fn missing_standard_descriptors_refuse() {
    for fd in [0, 1, 2] {
        let mut f = Fixture::role1();
        f.w.closed_std.push(fd);
        refuses(f, Refuse::FdInventory);
    }
}

#[test]
fn entry_never_closes_a_descriptor_it_did_not_open() {
    let mut f = Fixture::role1();
    f.w.inherited.push(5);
    let h = refuses(f, Refuse::FdInventory);
    assert!(h.open_fds().contains(&5));
}

#[test]
fn descriptor_store_must_be_disabled() {
    for mut f in both_roles() {
        f.w.bus
            .service("FileDescriptorStoreMax", crate::tests::dbus::Val::U(1));
        refuses(f, Refuse::FdStore);
    }
}

#[test]
fn notify_socket_file_is_root_owned_socket() {
    for st in [
        Ok(stat(0o100_644)),
        Ok(stat(0o120_777)),
        Ok(Stat {
            uid: 1,
            ..stat(0o140_777)
        }),
        Ok(Stat {
            gid: 1,
            ..stat(0o140_777)
        }),
        Err(-2),
    ] {
        let mut f = Fixture::role1();
        f.w.lstat("/run/systemd/notify", st);
        refuses(f, Refuse::NotifySocketFile);
    }
    // Role 2 has no notify socket to check.
    let mut f = Fixture::role2();
    f.w.lstat("/run/systemd/notify", Err(-2));
    accepts(f, Token::StopCleanup);
}

#[test]
fn runtime_directory_is_root_owned_0755() {
    for st in [
        Ok(stat(0o040_700)),
        Ok(stat(0o040_775)),
        Ok(stat(0o041_755)),
        Ok(stat(0o120_777)),
        Ok(Stat {
            uid: 1000,
            ..stat(0o040_755)
        }),
        Err(-2),
    ] {
        for mut f in both_roles() {
            f.w.lstat("/run/arxcovo", st);
            refuses(f, Refuse::RuntimeDirectoryFile);
        }
    }
}

#[test]
fn cgroup_must_be_one_v2_line() {
    for text in [
        String::new(),
        "0::/\n".into(),
        "0::/system.slice/arxd.service/supervisor".into(),
        "0::/system.slice/arxd.service/supervisor\n\n".into(),
        "1:name=systemd:/x\n0::/system.slice/arxd.service/supervisor\n".into(),
        "0::/system.slice//arxd.service/supervisor\n".into(),
        "0::/system.slice/arxd.service/supervisor/\n".into(),
        "0::system.slice/arxd.service/supervisor\n".into(),
        "0::/system.slice/arxd.service/super\0visor\n".into(),
        std::format!("0::/{}/supervisor\n", "a".repeat(600)),
    ] {
        let mut f = Fixture::role1();
        f.w.file("/proc/self/cgroup", text.as_bytes());
        let outcome = f.outcome();
        assert!(
            outcome == Err(Refuse::Cgroup) || outcome == Err(Refuse::CgroupLeaf),
            "{text:?} gave {outcome:?}"
        );
    }
    let mut f = Fixture::role1();
    f.w.files.remove(b"/proc/self/cgroup".as_slice());
    refuses(f, Refuse::Cgroup);
}

#[test]
fn cgroup_leaf_names_the_role_subgroup() {
    for leaf in ["/supervisor", "/.control", ""] {
        let mut f = Fixture::role1();
        if leaf != "/supervisor" {
            f.w.file(
                "/proc/self/cgroup",
                std::format!("0::{UNIT_CGROUP}{leaf}\n").as_bytes(),
            );
            refuses(f, Refuse::CgroupLeaf);
        }
    }
    let mut f = Fixture::role2();
    f.w.file(
        "/proc/self/cgroup",
        std::format!("0::{UNIT_CGROUP}/supervisor\n").as_bytes(),
    );
    refuses(f, Refuse::CgroupLeaf);
    let mut f = Fixture::role1();
    f.w.file("/proc/self/cgroup", b"0::/supervisor\n");
    refuses(f, Refuse::CgroupLeaf);
}

#[test]
fn pid1_control_group_must_match_the_kernel_cgroup() {
    for mut f in both_roles() {
        f.w.bus
            .service("ControlGroup", s("/system.slice/other.service"));
        refuses(f, Refuse::ControlGroup);
    }
    for mut f in both_roles() {
        f.w.bus
            .service("ControlGroup", s("/system.slice/arxd.service/supervisor"));
        refuses(f, Refuse::ControlGroup);
    }
}

#[test]
fn journal_stream_prefers_fd2() {
    // fd 2 is a journal stream: the value names fd 2, not fd 1.
    let mut f = Fixture::role1();
    f.set(
        "JOURNAL_STREAM",
        &std::format!("{JOURNAL_DEV}:{JOURNAL_INO_1}"),
    );
    refuses(f, Refuse::JournalStream);
    // fd 2 is not a stream socket to the journal: fd 1 counts.
    for fd2 in [
        not_a_socket(),
        StdFd {
            sock: Some((AF_UNIX, 2)),
            ..journal(JOURNAL_INO_2)
        },
        StdFd {
            sock: Some((10, SOCK_STREAM)),
            ..journal(JOURNAL_INO_2)
        },
        StdFd {
            peer: Some(b"/run/systemd/journal/stdout2".to_vec()),
            ..journal(JOURNAL_INO_2)
        },
        StdFd {
            peer: Some(Vec::new()),
            ..journal(JOURNAL_INO_2)
        },
    ] {
        let mut f = Fixture::role1();
        f.w.std[2] = fd2.clone();
        f.set(
            "JOURNAL_STREAM",
            &std::format!("{JOURNAL_DEV}:{JOURNAL_INO_1}"),
        );
        accepts(f, Token::ServiceRun);
        let mut f = Fixture::role2();
        f.w.std[2] = fd2;
        refuses(f, Refuse::JournalStream);
    }
}

#[test]
fn journal_stream_is_present_exactly_when_a_journal_fd_exists() {
    for mut f in both_roles() {
        f.w.std[1] = not_a_socket();
        f.w.std[2] = not_a_socket();
        f.remove("JOURNAL_STREAM");
        let role2 = f.argv[2] == b"stop-cleanup";
        accepts(
            f,
            if role2 {
                Token::StopCleanup
            } else {
                Token::ServiceRun
            },
        );
    }
    for mut f in both_roles() {
        f.w.std[1] = not_a_socket();
        f.w.std[2] = not_a_socket();
        refuses(f, Refuse::JournalStream);
    }
    for mut f in both_roles() {
        f.remove("JOURNAL_STREAM");
        refuses(f, Refuse::JournalStream);
    }
}

#[test]
fn journal_stream_value_is_canonical_dev_colon_ino() {
    for value in [
        "8-12345",
        "8:",
        ":12345",
        "08:12345",
        "8:12345:1",
        "8: 12345",
        "x:y",
    ] {
        let mut f = Fixture::role1();
        f.set("JOURNAL_STREAM", value);
        refuses(f, Refuse::JournalStreamValue);
    }
    for value in ["9:12345", "8:12346"] {
        let mut f = Fixture::role1();
        f.set("JOURNAL_STREAM", value);
        refuses(f, Refuse::JournalStream);
    }
}

#[test]
fn journal_probe_errors_refuse() {
    let mut f = Fixture::role1();
    f.w.std[2].stat = Err(-9);
    refuses(f, Refuse::JournalStream);
    let mut f = Fixture::role1();
    f.w.std[2].peer = None;
    refuses(f, Refuse::JournalStream);
}

#[test]
fn psi_unsupported_means_no_memory_pressure_keys() {
    for errno in [2, 25, 38, 92, 93, 94, 95, 96, 97] {
        for which in ["cpu", "io", "memory"] {
            // Open fails.
            let mut f = Fixture::role1();
            f.w.files.insert(
                std::format!("/proc/pressure/{which}").into_bytes(),
                Err(errno),
            );
            f.remove("MEMORY_PRESSURE_WATCH");
            f.remove("MEMORY_PRESSURE_WRITE");
            accepts(f, Token::ServiceRun);
            // Read fails.
            let mut f = Fixture::role2();
            f.w.files.insert(
                std::format!("/proc/pressure/{which}").into_bytes(),
                Ok(File::ReadError(errno)),
            );
            f.remove("MEMORY_PRESSURE_WATCH");
            f.remove("MEMORY_PRESSURE_WRITE");
            accepts(f, Token::StopCleanup);
            // With the keys present, PID 1 could not have set them.
            let mut f = Fixture::role1();
            f.w.files.insert(
                std::format!("/proc/pressure/{which}").into_bytes(),
                Err(errno),
            );
            refuses(f, Refuse::MemoryPressurePresence);
        }
    }
}

#[test]
fn other_psi_errors_refuse() {
    for errno in [1, 5, 13, 24] {
        let mut f = Fixture::role1();
        f.w.files.insert(
            b"/proc/pressure/memory".to_vec(),
            Ok(File::ReadError(errno)),
        );
        refuses(f, Refuse::MemoryPressurePresence);
        let mut f = Fixture::role1();
        f.w.files.insert(b"/proc/pressure/cpu".to_vec(), Err(errno));
        refuses(f, Refuse::MemoryPressurePresence);
    }
}

#[test]
fn memory_pressure_presence_follows_watch_and_accounting() {
    // (watch, MemoryAccounting, keys present, outcome)
    let ok = Ok(Token::ServiceRun);
    let presence = Err(Refuse::MemoryPressurePresence);
    for (watch, accounting, present, want) in [
        ("auto", true, true, ok),
        ("auto", true, false, presence),
        ("auto", false, false, ok),
        ("auto", false, true, presence),
        ("yes", false, true, ok),
        ("yes", true, false, presence),
        ("skip", true, false, ok),
        ("skip", true, true, presence),
        ("no", false, false, presence),
        ("no", true, true, presence),
        ("bogus", true, true, Err(Refuse::MemoryPressureConfig)),
        ("", true, true, Err(Refuse::MemoryPressureConfig)),
    ] {
        let mut f = Fixture::role1();
        f.w.bus.service("MemoryPressureWatch", s(watch));
        f.w.bus
            .service("MemoryAccounting", crate::tests::dbus::Val::B(accounting));
        if !present {
            f.remove("MEMORY_PRESSURE_WATCH");
            f.remove("MEMORY_PRESSURE_WRITE");
        }
        assert_eq!(f.outcome(), want, "{watch} {accounting} {present}");
    }
}

#[test]
fn memory_pressure_no_without_psi_is_accepted() {
    let mut f = Fixture::role1();
    f.w.files.insert(b"/proc/pressure/io".to_vec(), Err(2));
    f.w.bus.service("MemoryPressureWatch", s("no"));
    f.remove("MEMORY_PRESSURE_WATCH");
    f.remove("MEMORY_PRESSURE_WRITE");
    accepts(f, Token::ServiceRun);
}

#[test]
fn memory_pressure_threshold_must_be_the_default() {
    for mut f in both_roles() {
        f.w.bus.service(
            "MemoryPressureThresholdUSec",
            crate::tests::dbus::Val::T(100_000),
        );
        refuses(f, Refuse::MemoryPressureConfig);
    }
    // Without the keys, the threshold does not matter.
    let mut f = Fixture::role1();
    f.w.bus.service(
        "MemoryPressureThresholdUSec",
        crate::tests::dbus::Val::T(100_000),
    );
    f.w.bus.service("MemoryPressureWatch", s("skip"));
    f.remove("MEMORY_PRESSURE_WATCH");
    f.remove("MEMORY_PRESSURE_WRITE");
    accepts(f, Token::ServiceRun);
}

#[test]
fn memory_pressure_values_and_file_are_pinned() {
    for value in [
        "/sys/fs/cgroup/system.slice/arxd.service/supervisor/memory.pressure",
        "/sys/fs/cgroup/system.slice/other.service/memory.pressure",
        "/dev/null",
        "/sys/fs/cgroup/system.slice/arxd.service/memory.pressure/",
    ] {
        let mut f = Fixture::role1();
        f.set("MEMORY_PRESSURE_WATCH", value);
        refuses(f, Refuse::MemoryPressureWatchValue);
    }
    for value in [
        "c29tZSAxMDAwMDAgMjAwMDAwMAA=",
        "c29tZSAyMDAwMDAgMjAwMDAwMA==",
        "x",
    ] {
        let mut f = Fixture::role2();
        f.set("MEMORY_PRESSURE_WRITE", value);
        refuses(f, Refuse::MemoryPressureWriteValue);
    }
    for st in [
        Ok(stat(0o100_666)),
        Ok(stat(0o100_444)),
        Ok(stat(0o120_777)),
        Ok(Stat {
            uid: 1000,
            ..stat(0o100_644)
        }),
        Err(-2),
    ] {
        let mut f = Fixture::role1();
        f.w.lstat(&super::watch_path(), st);
        refuses(f, Refuse::MemoryPressureFile);
    }
}

#[test]
fn clock_failures_refuse() {
    let mut f = Fixture::role1();
    f.w.clock = None;
    refuses(f, Refuse::Clock);
    let mut f = Fixture::role1();
    f.w.clock = Some(u64::MAX - 10);
    refuses(f, Refuse::Clock);
}

#[test]
fn the_whole_validation_shares_one_budget() {
    // Every clock read costs 3 s: the final check sees the 5 s budget spent.
    for mut f in both_roles() {
        f.w.tick = 3_000_000_000;
        refuses(f, Refuse::Timeout);
    }
    // Every wait costs a clock read: the budget runs out mid-session.
    for mut f in both_roles() {
        f.w.tick = 100_000_000;
        f.w.bus.flaky = true;
        let h = refuses(f, Refuse::Timeout);
        assert!(!h.w.borrow().bus.calls.is_empty());
    }
}

#[test]
fn journal_fd1_is_probed_even_when_fd2_is_a_journal_stream() {
    // fd 2 is a valid journal stream and `JOURNAL_STREAM` names it; a probe
    // failure on fd 1 still refuses in both roles.
    let fstat_fails = StdFd {
        stat: Err(-9),
        ..journal(JOURNAL_INO_1)
    };
    let sock_opt_fails = StdFd {
        sock: None,
        ..journal(JOURNAL_INO_1)
    };
    let getpeername_fails = StdFd {
        peer: None,
        ..journal(JOURNAL_INO_1)
    };
    for fd1 in [fstat_fails, sock_opt_fails, getpeername_fails] {
        for mut f in both_roles() {
            f.w.std[1] = fd1.clone();
            refuses(f, Refuse::JournalStream);
        }
    }
    // fd 1 that is simply not a journal stream does not matter.
    for mut f in both_roles() {
        let want = if f.argv[2] == b"run" {
            Token::ServiceRun
        } else {
            Token::StopCleanup
        };
        f.w.std[1] = not_a_socket();
        accepts(f, want);
    }
}

#[test]
fn interrupted_descriptor_scans_retry_a_bounded_number_of_times() {
    for mut f in both_roles() {
        let want = if f.argv[2] == b"run" {
            Token::ServiceRun
        } else {
            Token::StopCleanup
        };
        f.w.getdents_eintr = 3;
        accepts(f, want);
    }
    for mut f in both_roles() {
        f.w.getdents_eintr = 1000;
        refuses(f, Refuse::FdInventory);
    }
}
