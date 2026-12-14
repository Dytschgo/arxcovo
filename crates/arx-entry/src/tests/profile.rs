//! The closed two-profile `systemd` table (ADR 0101, owner decision
//! 2026-12-14, "Two-profile systemd table"): Manager `Version` selects exactly
//! one row inside the invocation bracket, and the service's `PATH` and `LANG`
//! and PID 1's Manager `Environment` must all come from that row.

use std::string::String;
use std::vec;
use std::vec::Vec;

use super::dbus::Val;
use super::{ARCH, Fixture, Row, UBUNTU, accepts, refuses, strings};
use crate::Token;
use crate::profile::Profile;
use crate::refuse::Refuse;
use crate::tests::mock::{MANAGER_IFACE, MANAGER_OBJECT};

const ROWS: [&Row; 2] = [&UBUNTU, &ARCH];

/// Role 1 and Role 2 on `row`.
fn both_roles(row: &Row) -> [Fixture; 2] {
    [Fixture::role1().on(row), Fixture::role2().on(row)]
}

fn token(f: &Fixture) -> Token {
    if f.argv[2] == b"run" {
        Token::ServiceRun
    } else {
        Token::StopCleanup
    }
}

/// The other row.
fn other(row: &Row) -> &'static Row {
    if row.version == UBUNTU.version {
        &ARCH
    } else {
        &UBUNTU
    }
}

/// A `s` variant of `value` followed by `tail` (its NUL included), padded
/// after the one-byte variant signature.
fn raw_string(value: &[u8], tail: &[u8]) -> Val {
    let mut raw = vec![0];
    raw.extend_from_slice(&(value.len() as u32).to_le_bytes());
    raw.extend_from_slice(value);
    raw.extend_from_slice(tail);
    Val::Raw(b"s".to_vec(), raw)
}

#[test]
fn the_table_has_exactly_the_two_pinned_rows() {
    assert_eq!(
        Profile::of_version(b"259.5-0ubuntu3"),
        Ok(Profile::Ubuntu2595)
    );
    assert_eq!(Profile::of_version(b"262.1-1-arch"), Ok(Profile::Arch2621));
    for (profile, row) in [(Profile::Ubuntu2595, &UBUNTU), (Profile::Arch2621, &ARCH)] {
        assert_eq!(profile.path(), row.path.as_bytes());
        assert_eq!(profile.lang(), row.lang.as_bytes());
        assert_eq!(profile.manager_lang(), row.manager[0].as_bytes());
        assert_eq!(profile.manager_path(), row.manager[1].as_bytes());
    }
    // The ADR's row values, spelled out once more independently.
    assert_eq!(
        Profile::Ubuntu2595.path(),
        b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
    );
    assert_eq!(Profile::Ubuntu2595.lang(), b"C.UTF-8");
    assert_eq!(
        Profile::Arch2621.path(),
        b"/usr/local/sbin:/usr/local/bin:/usr/bin"
    );
    assert_eq!(Profile::Arch2621.lang(), b"en_US.UTF-8");
}

#[test]
fn row1_ubuntu_259_5_is_accepted_in_both_roles() {
    // The default fixtures are row 1; `on(&UBUNTU)` changes nothing.
    for f in [Fixture::role1(), Fixture::role2()]
        .into_iter()
        .chain(both_roles(&UBUNTU))
    {
        let want = token(&f);
        accepts(f, want);
    }
}

#[test]
fn row2_arch_262_1_is_accepted_in_both_roles() {
    for f in both_roles(&ARCH) {
        let want = token(&f);
        let h = accepts(f, want);
        assert_eq!(h.open_fds(), vec![0, 1, 2]);
    }
    // A clean exit of the main process is a Role 2 accept on row 2 too.
    let mut f = Fixture::role2().on(&ARCH);
    f.set("SERVICE_RESULT", "success");
    f.set("EXIT_STATUS", "0");
    f.w.bus.service("Result", super::s("success"));
    f.exec_main(super::MAIN_PID, 2000, 5000, 1, 0);
    accepts(f, Token::StopCleanup);
}

#[test]
fn any_other_manager_version_refuses() {
    for version in [
        "262.1-2-arch",
        "262.2-1-arch",
        "259.5-0ubuntu4",
        "259.5-0ubuntu3 ",
        " 259.5-0ubuntu3",
        "259.5-0ubuntu",
        "259.5",
        "259",
        "262.1",
        "262.1-1",
        "262.1-1-ARCH",
        "262.1-1-arch-x",
        "259.5-0ubuntu3262.1-1-arch",
        "",
        "258",
    ] {
        for row in ROWS {
            for mut f in both_roles(row) {
                f.version(version);
                let h = refuses(f, Refuse::ManagerVersion);
                // Nothing profile-specific was read after the refusal.
                let reads = h.w.borrow().bus.reads();
                assert_eq!(reads, ["GetUnitByPIDFD", "InvocationID", "Version"]);
            }
        }
    }
}

#[test]
fn a_non_string_or_missing_manager_version_refuses() {
    for v in [
        Val::U(259),
        Val::T(262),
        Val::B(true),
        Val::Ay(b"259.5-0ubuntu3".to_vec()),
        Val::As(vec![String::from("259.5-0ubuntu3")]),
        Val::As(vec![]),
    ] {
        for row in ROWS {
            for mut f in both_roles(row) {
                f.w.bus
                    .set(MANAGER_OBJECT, MANAGER_IFACE, b"Version", v.clone());
                refuses(f, Refuse::VariantType);
            }
        }
    }
    // A string variant followed by trailing bytes, and one with an interior
    // NUL, each around the row's exact Version.
    for row in ROWS {
        for (tail, why) in [
            (&b"\0\x07"[..], Refuse::PropertyShape),
            (&b"\0\0\0\0\0"[..], Refuse::PropertyShape),
        ] {
            for mut f in both_roles(row) {
                f.w.bus.set(
                    MANAGER_OBJECT,
                    MANAGER_IFACE,
                    b"Version",
                    raw_string(row.version.as_bytes(), tail),
                );
                refuses(f, why);
            }
        }
        let mut nul = Vec::from(row.version.as_bytes());
        nul.insert(5, 0);
        for mut f in both_roles(row) {
            f.w.bus.set(
                MANAGER_OBJECT,
                MANAGER_IFACE,
                b"Version",
                raw_string(&nul, b"\0"),
            );
            refuses(f, Refuse::BusMessage);
        }
    }
    // PID 1 without the property answers with an error.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.w.bus.props.remove(&(
                MANAGER_OBJECT.to_vec(),
                MANAGER_IFACE.to_vec(),
                b"Version".to_vec(),
            ));
            refuses(f, Refuse::BusErrorReply);
        }
    }
}

#[test]
fn the_other_rows_path_refuses() {
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("PATH", other(row).path);
            refuses(f, Refuse::PathValue);
        }
    }
}

#[test]
fn the_other_rows_lang_refuses() {
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("LANG", other(row).lang);
            refuses(f, Refuse::LangValue);
        }
    }
}

#[test]
fn the_other_rows_path_and_lang_pair_refuses() {
    // The whole envp pair of the other row, with this row's Version and
    // Manager Environment.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("PATH", other(row).path);
            f.set("LANG", other(row).lang);
            refuses(f, Refuse::PathValue);
        }
    }
}

#[test]
fn the_other_rows_manager_environment_refuses() {
    for row in ROWS {
        for mut f in both_roles(row) {
            f.manager_environment(&other(row).manager);
            refuses(f, Refuse::ManagerEnvironment);
        }
    }
}

#[test]
fn a_manager_environment_mixing_both_rows_refuses() {
    for row in ROWS {
        let o = other(row);
        for env in [
            [row.manager[0], o.manager[1]],
            [o.manager[0], row.manager[1]],
        ] {
            for mut f in both_roles(row) {
                f.manager_environment(&env);
                refuses(f, Refuse::ManagerEnvironment);
            }
        }
        for env in [
            &[row.manager[0], row.manager[1], o.manager[1]][..],
            &[row.manager[0], o.manager[0], row.manager[1]][..],
            &[o.manager[0], o.manager[1], row.manager[0], row.manager[1]][..],
            &[row.manager[1], row.manager[0]][..],
        ] {
            for mut f in both_roles(row) {
                f.manager_environment(env);
                refuses(f, Refuse::ManagerEnvironment);
            }
        }
    }
}

#[test]
fn the_other_rows_version_with_this_rows_values_refuses() {
    // Version of one row, everything else of the other: envp is compared
    // with the row Version selects, so the envp mismatch refuses first.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.version(other(row).version);
            refuses(f, Refuse::PathValue);
        }
    }
    // Version and envp of one row, Manager Environment of the other.
    for row in ROWS {
        for mut f in both_roles(other(row)) {
            f.manager_environment(&row.manager);
            refuses(f, Refuse::ManagerEnvironment);
        }
    }
    // Version and Manager Environment of one row, envp of the other.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("PATH", other(row).path);
            f.set("LANG", other(row).lang);
            refuses(f, Refuse::PathValue);
        }
    }
    // Version of one row with only the matching PATH; LANG from the other.
    for row in ROWS {
        for mut f in both_roles(other(row)) {
            f.version(row.version);
            f.set("PATH", row.path);
            refuses(f, Refuse::LangValue);
        }
    }
}

#[test]
fn version_is_read_once_inside_the_invocation_bracket_before_the_manager_environment() {
    for row in ROWS {
        for f in both_roles(row) {
            let (result, h) = f.run();
            assert!(result.is_ok(), "{result:?}");
            let w = h.w.borrow();
            let reads = w.bus.reads();
            assert_eq!(
                &reads[..4],
                ["GetUnitByPIDFD", "InvocationID", "Version", "Environment"]
            );
            assert_eq!(
                &reads[reads.len() - 2..],
                ["GetUnitByPIDFD", "InvocationID"]
            );
            assert_eq!(reads.iter().filter(|r| *r == "Version").count(), 1);
            // Version and the first Environment are both Manager properties.
            for call in &w.bus.calls[2..4] {
                assert_eq!(call.path, MANAGER_OBJECT);
                assert_eq!(call.args[0], MANAGER_IFACE);
            }
        }
    }
}

#[test]
fn a_profile_value_is_compared_only_after_version_selects_a_row() {
    // A PATH that fits no row: the unknown Version still refuses first,
    // because PATH is not compared before the row is known.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("PATH", "/usr/bin");
            f.version("262.1-2-arch");
            refuses(f, Refuse::ManagerVersion);
        }
    }
    // With a known Version the same PATH refuses as a PATH value, after the
    // Version read and before the Manager Environment read.
    for row in ROWS {
        for mut f in both_roles(row) {
            f.set("PATH", "/usr/bin");
            let h = refuses(f, Refuse::PathValue);
            assert_eq!(
                h.w.borrow().bus.reads(),
                ["GetUnitByPIDFD", "InvocationID", "Version"]
            );
        }
    }
}

#[test]
fn the_allowlist_still_bounds_path_and_lang_before_the_bus() {
    // Missing, empty, duplicate or over-limit PATH and LANG refuse in the
    // envp parse, on either row, before entry connects to PID 1.
    for row in ROWS {
        for key in ["PATH", "LANG"] {
            for mut f in both_roles(row) {
                f.remove(key);
                let h = refuses(f, Refuse::MissingKey);
                assert!(h.w.borrow().bus.calls.is_empty());
            }
            for mut f in both_roles(row) {
                f.remove(key);
                f.push(&std::format!("{key}="));
                let h = refuses(f, Refuse::MalformedEntry);
                assert!(h.w.borrow().bus.calls.is_empty());
            }
            for mut f in both_roles(row) {
                f.remove(key);
                f.push(&std::format!(
                    "{key}={}",
                    "x".repeat(crate::host::MAX_STRING)
                ));
                let h = refuses(f, Refuse::MalformedEntry);
                assert!(h.w.borrow().bus.calls.is_empty());
            }
        }
        // A duplicate of either value, even the other row's.
        for entry in [
            std::format!("PATH={}", row.path),
            std::format!("PATH={}", other(row).path),
            std::format!("LANG={}", other(row).lang),
        ] {
            let mut f = Fixture::role2().on(row);
            f.remove("EXIT_CODE");
            f.remove("EXIT_STATUS");
            f.push(&entry);
            let h = refuses(f, Refuse::DuplicateKey);
            assert!(h.w.borrow().bus.calls.is_empty());
        }
        // LANGUAGE and LC_* stay forbidden on row 2 as on row 1.
        for entry in [
            "LANGUAGE=en_US",
            "LC_ALL=en_US.UTF-8",
            "LC_CTYPE=en_US.UTF-8",
        ] {
            for mut f in both_roles(row) {
                f.remove("MEMORY_PRESSURE_WATCH");
                f.remove("MEMORY_PRESSURE_WRITE");
                f.push(entry);
                refuses(f, Refuse::KeyNotAllowed);
            }
        }
    }
}

#[test]
fn row2_keeps_every_other_grounding() {
    // A unit environment addition, a descriptor store and a manager
    // Environment with an extra key still refuse on row 2.
    for mut f in both_roles(&ARCH) {
        f.w.bus
            .service("Environment", strings(&["LANG=en_US.UTF-8"]));
        refuses(f, Refuse::UnitEnvironment);
    }
    for mut f in both_roles(&ARCH) {
        f.w.bus.service("FileDescriptorStoreMax", Val::U(8));
        refuses(f, Refuse::FdStore);
    }
    for mut f in both_roles(&ARCH) {
        f.manager_environment(&[
            ARCH.manager[0],
            ARCH.manager[1],
            "SYSTEMD_DEFAULT_MOUNT_RATE_LIMIT_BURST=30",
        ]);
        refuses(f, Refuse::ManagerEnvironment);
    }
    for mut f in both_roles(&ARCH) {
        f.push("CPU_PRESSURE_WATCH=/x");
        f.remove("MEMORY_PRESSURE_WATCH");
        f.remove("MEMORY_PRESSURE_WRITE");
        refuses(f, Refuse::KeyNotAllowed);
    }
}
