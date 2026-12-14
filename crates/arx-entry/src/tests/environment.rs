//! The closed environment allowlist, the per-key canonical values, Decision
//! A1, and the locale vectors (ADR 0101).

use super::{Fixture, accepts, refuses, strings};
use crate::Token;
use crate::refuse::Refuse;
use crate::tests::mock::{MANAGER_IFACE, MANAGER_OBJECT};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

fn both_roles() -> [Fixture; 2] {
    [Fixture::role1(), Fixture::role2()]
}

#[test]
fn decision_a1_mainpid_and_mainpidfdid_refuse_in_both_roles() {
    for key in ["MAINPID=4242", "MAINPIDFDID=123"] {
        for mut f in both_roles() {
            f.remove("LANG");
            f.push(key);
            refuses(f, Refuse::MainPid);
        }
    }
}

#[test]
fn forbidden_keys_refuse() {
    for entry in [
        "LISTEN_FDS=1",
        "LISTEN_PID=4242",
        "LISTEN_FDNAMES=x",
        "FDSTORE=1",
        "MANAGERPID=1",
        "MANAGERPIDFDID=2",
        "PIDFILE=/run/x",
        "WATCHDOG_USEC=1",
        "WATCHDOG_PID=4242",
        "TMPDIR=/tmp",
        "CREDENTIALS_DIRECTORY=/run/credentials/arxd.service",
        "LOG_NAMESPACE=x",
        "REMOTE_ADDR=1.2.3.4",
        "SO_COOKIE=1",
        "MONITOR_SERVICE_RESULT=x",
        "TRIGGER_UNIT=x",
        "DEBUG_INVOCATION=1",
        "LOGNAME=root",
        "HOME=/root",
        "SHELL=/bin/sh",
        "TERM=linux",
        "COLORTERM=truecolor",
        "NO_COLOR=1",
        "LANGUAGE=en",
        "LC_ALL=C",
        "LC_CTYPE=C.UTF-8",
        "LC_MESSAGES=C",
        "CPU_PRESSURE_WATCH=/x",
        "IO_PRESSURE_WATCH=/x",
        "LD_PRELOAD=/x.so",
        "LD_LIBRARY_PATH=/x",
        "NSS_FOO=1",
        "GLIBC_TUNABLES=x",
        "SYSTEMD_LOG_LEVEL=debug",
        "SYSTEMD_EXEC_PIDX=1",
        "INVOCATION_ID_=1",
        "path=/usr/bin",
    ] {
        for mut f in both_roles() {
            f.remove("LANG");
            f.push(entry);
            refuses(f, Refuse::KeyNotAllowed);
        }
    }
}

#[test]
fn role_specific_keys_refuse_in_the_other_role() {
    let mut f = Fixture::role1();
    f.remove("LANG");
    f.push("SERVICE_RESULT=success");
    refuses(f, Refuse::KeyNotAllowed);
    let mut f = Fixture::role1();
    f.remove("LANG");
    f.push("EXIT_CODE=exited");
    refuses(f, Refuse::KeyNotAllowed);
    let mut f = Fixture::role2();
    f.remove("LANG");
    f.push("NOTIFY_SOCKET=/run/systemd/notify");
    refuses(f, Refuse::KeyNotAllowed);
}

#[test]
fn malformed_entries_refuse() {
    for (entry, why) in [
        ("", Refuse::EmptyEntry),
        ("LANG", Refuse::MalformedEntry),
        ("=C.UTF-8", Refuse::MalformedEntry),
        ("LANG=", Refuse::MalformedEntry),
    ] {
        for mut f in both_roles() {
            f.remove("LANG");
            f.push(entry);
            refuses(f, why);
        }
    }
    let mut f = Fixture::role1();
    f.remove("LANG");
    f.push(&std::format!(
        "LANG={}",
        "x".repeat(crate::host::MAX_STRING)
    ));
    refuses(f, Refuse::MalformedEntry);
}

#[test]
fn duplicate_keys_refuse() {
    for key in ["LANG=C.UTF-8", "SYSTEMD_EXEC_PID=4242", PATH] {
        let mut f = Fixture::role2();
        f.remove("EXIT_CODE");
        f.remove("EXIT_STATUS");
        f.push(key);
        refuses(f, Refuse::DuplicateKey);
    }
}

#[test]
fn too_many_entries_refuse() {
    let mut f = Fixture::role1();
    f.push("A=b");
    refuses(f, Refuse::TooManyEntries);
    let mut f = Fixture::role2();
    f.push("A=b");
    refuses(f, Refuse::TooManyEntries);
    // The host's scan saturates; a long environment still refuses.
    let mut f = Fixture::role1();
    for i in 0..200 {
        f.push(&std::format!("K{i}=v"));
    }
    refuses(f, Refuse::TooManyEntries);
}

#[test]
fn every_always_required_key_is_required() {
    for key in [
        "INVOCATION_ID",
        "USER",
        "RUNTIME_DIRECTORY",
        "SYSTEMD_EXEC_PID",
        "PATH",
        "LANG",
    ] {
        for mut f in both_roles() {
            f.remove(key);
            refuses(f, Refuse::MissingKey);
        }
    }
    let mut f = Fixture::role1();
    f.remove("NOTIFY_SOCKET");
    refuses(f, Refuse::MissingKey);
    let mut f = Fixture::role2();
    f.remove("SERVICE_RESULT");
    refuses(f, Refuse::MissingKey);
}

#[test]
fn conditional_pairs_are_both_or_neither() {
    for key in ["MEMORY_PRESSURE_WATCH", "MEMORY_PRESSURE_WRITE"] {
        for mut f in both_roles() {
            f.remove(key);
            refuses(f, Refuse::PairIncomplete);
        }
    }
    for key in ["EXIT_CODE", "EXIT_STATUS"] {
        let mut f = Fixture::role2();
        f.remove(key);
        refuses(f, Refuse::PairIncomplete);
    }
}

#[test]
fn pinned_values_refuse_when_altered() {
    for (key, value, why) in [
        (
            "INVOCATION_ID",
            "0123456789ABCDEFFEDCBA9876543210",
            Refuse::InvocationId,
        ),
        (
            "INVOCATION_ID",
            "0123456789abcdeffedcba987654321",
            Refuse::InvocationId,
        ),
        (
            "INVOCATION_ID",
            "0123456789abcdef-edcba9876543210",
            Refuse::InvocationId,
        ),
        ("USER", "nobody", Refuse::UserValue),
        ("USER", "root ", Refuse::UserValue),
        (
            "RUNTIME_DIRECTORY",
            "/run/arxcovo/",
            Refuse::RuntimeDirectoryValue,
        ),
        (
            "RUNTIME_DIRECTORY",
            "/run/arxcovo:/run/other",
            Refuse::RuntimeDirectoryValue,
        ),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/bin",
            Refuse::PathValue,
        ),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/tmp",
            Refuse::PathValue,
        ),
        ("LANG", "en_US.UTF-8", Refuse::LangValue),
        ("LANG", "C.utf8", Refuse::LangValue),
        ("LANG", "C", Refuse::LangValue),
        ("SYSTEMD_EXEC_PID", "4243", Refuse::ExecPidValue),
        ("SYSTEMD_EXEC_PID", "04242", Refuse::ExecPidValue),
        ("SYSTEMD_EXEC_PID", "+4242", Refuse::ExecPidValue),
    ] {
        for mut f in both_roles() {
            f.set(key, value);
            refuses(f, why);
        }
    }
    let mut f = Fixture::role1();
    f.set("NOTIFY_SOCKET", "/run/systemd/notify2");
    refuses(f, Refuse::NotifySocketValue);
    let mut f = Fixture::role1();
    f.set("NOTIFY_SOCKET", "@/run/systemd/notify");
    refuses(f, Refuse::NotifySocketValue);
    for value in ["bogus", "Success", "success ", "exit_code"] {
        let mut f = Fixture::role2();
        f.set("SERVICE_RESULT", value);
        refuses(f, Refuse::ServiceResultValue);
    }
}

#[test]
fn every_service_result_token_is_accepted_when_pid1_agrees() {
    for token in [
        "success",
        "resources",
        "protocol",
        "timeout",
        "exit-code",
        "signal",
        "core-dump",
        "watchdog",
        "start-limit-hit",
        "oom-kill",
        "exec-condition",
    ] {
        let mut f = Fixture::role2();
        f.set("SERVICE_RESULT", token);
        f.w.bus.service("Result", super::s(token));
        accepts(f, Token::StopCleanup);
    }
}

#[test]
fn locale_unchanged_lang_with_exact_manager_environment_is_accepted() {
    for f in both_roles() {
        let (result, h) = f.run();
        assert!(result.is_ok(), "{result:?}");
        let manager = h.w.borrow().bus.calls.iter().any(|c| {
            c.path == MANAGER_OBJECT && c.args.first().is_some_and(|i| i == MANAGER_IFACE)
        });
        assert!(manager, "the manager environment was read");
    }
}

#[test]
fn locale_missing_or_altered_lang_refuses() {
    for mut f in both_roles() {
        f.remove("LANG");
        refuses(f, Refuse::MissingKey);
    }
    for mut f in both_roles() {
        f.set("LANG", "C.UTF-9");
        refuses(f, Refuse::LangValue);
    }
}

#[test]
fn locale_injected_language_lc_and_terminal_keys_refuse() {
    for entry in [
        "LANGUAGE=C",
        "LC_ALL=C.UTF-8",
        "LC_NUMERIC=C",
        "TERM=vt220",
        "COLORTERM=1",
        "NO_COLOR=1",
    ] {
        for mut f in both_roles() {
            f.remove("MEMORY_PRESSURE_WATCH");
            f.remove("MEMORY_PRESSURE_WRITE");
            f.push(entry);
            refuses(f, Refuse::KeyNotAllowed);
        }
    }
}

#[test]
fn locale_manager_environment_must_be_exactly_lang_then_path() {
    for env in [
        &[PATH, "LANG=C.UTF-8"][..],
        &["LANG=C.UTF-8"][..],
        &[PATH][..],
        &[][..],
        &["LANG=C.UTF-8", PATH, "TERM=linux"][..],
        &["LANG=C.UTF-8", PATH, PATH][..],
        &["LANG=C.UTF-8", "PATH=/usr/bin"][..],
        &["LANG=en_US.UTF-8", PATH][..],
        &["LANGUAGE=C", PATH][..],
    ] {
        for mut f in both_roles() {
            f.w.bus
                .set(MANAGER_OBJECT, MANAGER_IFACE, b"Environment", strings(env));
            refuses(f, Refuse::ManagerEnvironment);
        }
    }
}

#[test]
fn unit_environment_additions_refuse() {
    for (name, value) in [
        ("Environment", strings(&["LANG=C.UTF-8"])),
        ("Environment", strings(&["FOO=1"])),
        (
            "EnvironmentFiles",
            crate::tests::dbus::Val::Asb(std::vec![("/etc/default/arxd".into(), true)]),
        ),
        ("PassEnvironment", strings(&["TERM"])),
    ] {
        for mut f in both_roles() {
            f.w.bus.service(name, value.clone());
            refuses(f, Refuse::UnitEnvironment);
        }
    }
}
