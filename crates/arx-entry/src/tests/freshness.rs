//! Role 2 freshness (ADR 0101): the `ExecMain*` tuple against
//! `I = InactiveExitTimestampMonotonic` and `U = ExecStopPost` start, the
//! no-main-record shape, `RestartMode`, `EXIT_CODE`/`EXIT_STATUS`, and the
//! `daemon-reload` boundary.

use std::boxed::Box;
use std::vec;

use super::dbus::Val;
use super::mock::Action;
use super::{Fixture, MAIN_PID, accepts, refuses, s, stop_post};
use crate::Token;
use crate::refuse::Refuse;

/// A Role 2 fixture with `I`, `L`, `X` and `U`.
#[allow(clippy::many_single_char_names)] // ADR 0101's names
fn timeline(i: u64, l: u64, x: u64, u: u64) -> Fixture {
    let mut f = Fixture::role2();
    f.w.bus.unit("InactiveExitTimestampMonotonic", Val::T(i));
    f.exec_main(MAIN_PID, l, x, 1, 1);
    f.w.bus
        .service("ExecStopPost", Val::StopPost(vec![stop_post(u)]));
    f
}

/// A Role 2 fixture for a failed start with no main record.
fn no_main(result: &str) -> Fixture {
    let mut f = Fixture::role2();
    f.remove("EXIT_CODE");
    f.remove("EXIT_STATUS");
    f.set("SERVICE_RESULT", result);
    f.w.bus.service("Result", s(result));
    f.exec_main(0, 0, 0, 0, 0);
    f
}

#[test]
fn a_whole_stale_tuple_from_a_prior_activation_refuses() {
    // PID, L and X of the previous run, with the same exit class and status,
    // a current InvocationID in both rounds, a current ControlPID, a current
    // I and a current U: X < I gives it away.
    let mut f = timeline(10_000, 2000, 5000, 12_000);
    f.exec_main(MAIN_PID, 2000, 5000, 1, 1);
    let h = refuses(f, Refuse::Freshness);
    assert_eq!(h.w.borrow().bus.passed.len(), 2, "both rounds ran");
}

#[test]
fn a_main_process_failing_before_ready_is_accepted() {
    // I < X < U and L < X < U, including the ordinary case L < I.
    accepts(timeline(1500, 2000, 5000, 6000), Token::StopCleanup);
    accepts(timeline(3000, 2000, 5000, 6000), Token::StopCleanup);
    accepts(timeline(1, 1, 2, 3), Token::StopCleanup);
}

#[test]
fn boundary_equalities_and_zero_timestamps_refuse() {
    for (i, l, x, u) in [
        (1500, 5000, 5000, 6000), // L == X
        (5000, 2000, 5000, 6000), // I == X
        (1500, 2000, 6000, 6000), // X == U
        (1500, 2000, 7000, 6000), // X > U
        (1500, 6000, 5000, 7000), // L > X
        (0, 2000, 5000, 6000),    // I == 0
    ] {
        refuses(timeline(i, l, x, u), Refuse::Freshness);
    }
    // L == 0 with an exit is neither accepted shape.
    refuses(timeline(1500, 0, 5000, 6000), Refuse::ExitRecord);
}

#[test]
fn a_failed_start_without_a_main_record_is_accepted() {
    for result in [
        "resources",
        "exit-code",
        "timeout",
        "protocol",
        "start-limit-hit",
        "exec-condition",
    ] {
        accepts(no_main(result), Token::StopCleanup);
    }
}

#[test]
fn no_main_record_refuses_with_exit_keys_success_or_nonzero_fields() {
    let mut f = no_main("resources");
    f.set("EXIT_CODE", "exited");
    f.set("EXIT_STATUS", "1");
    refuses(f, Refuse::NoMainRecord);
    refuses(no_main("success"), Refuse::NoMainRecord);
    for (pid, start, exit, code, status) in [
        (MAIN_PID, 0, 0, 0, 0),
        (0, 2000, 0, 0, 0),
        (0, 0, 5000, 0, 0),
        (0, 0, 0, 1, 0),
        (0, 0, 0, 0, 1),
        (MAIN_PID, 2000, 0, 0, 0),
    ] {
        let mut f = no_main("resources");
        f.exec_main(pid, start, exit, code, status);
        refuses(f, Refuse::ExitRecord);
    }
}

#[test]
fn an_automatic_restart_under_restart_mode_normal_is_accepted() {
    // The restart refreshed I; the failed main run of this activation follows it.
    accepts(timeline(20_000, 20_500, 21_000, 21_500), Token::StopCleanup);
    for mode in ["direct", "debug", "", "Normal"] {
        let mut f = timeline(20_000, 20_500, 21_000, 21_500);
        f.w.bus.service("RestartMode", s(mode));
        refuses(f, Refuse::RestartMode);
    }
}

#[test]
fn a_main_record_requires_the_exit_keys() {
    let mut f = Fixture::role2();
    f.remove("EXIT_CODE");
    f.remove("EXIT_STATUS");
    refuses(f, Refuse::ExitRecord);
}

#[test]
fn exit_code_and_status_match_the_main_record() {
    // (code, status, EXIT_CODE, EXIT_STATUS, outcome)
    let ok = Ok(Token::StopCleanup);
    for (code, status, exit_code, exit_status, want) in [
        (1, 0, "exited", "0", ok),
        (1, 1, "exited", "1", ok),
        (1, 255, "exited", "255", ok),
        (1, 1, "exited", "01", Err(Refuse::ExitStatusValue)),
        (1, 1, "exited", "2", Err(Refuse::ExitStatusValue)),
        (1, 256, "exited", "256", Err(Refuse::ExitRecord)),
        (1, -1, "exited", "-1", Err(Refuse::ExitRecord)),
        (1, 1, "killed", "1", Err(Refuse::ExitCodeValue)),
        (2, 15, "killed", "TERM", ok),
        (2, 9, "killed", "KILL", ok),
        (2, 1, "killed", "HUP", ok),
        (2, 16, "killed", "STKFLT", ok),
        (2, 26, "killed", "VTALRM", ok),
        (2, 28, "killed", "WINCH", ok),
        (2, 29, "killed", "IO", ok),
        (2, 31, "killed", "SYS", ok),
        (3, 11, "dumped", "SEGV", ok),
        (3, 6, "dumped", "ABRT", ok),
        (2, 32, "killed", "32", ok),
        (2, 33, "killed", "33", ok),
        (2, 34, "killed", "RTMIN+0", ok),
        (2, 64, "killed", "RTMIN+30", ok),
        (2, 15, "killed", "SIGTERM", Err(Refuse::ExitStatusValue)),
        (2, 15, "killed", "15", Err(Refuse::ExitStatusValue)),
        (2, 15, "dumped", "TERM", Err(Refuse::ExitCodeValue)),
        (2, 0, "killed", "0", Err(Refuse::ExitRecord)),
        (2, 65, "killed", "RTMIN+31", Err(Refuse::ExitRecord)),
        (3, 11, "killed", "SEGV", Err(Refuse::ExitCodeValue)),
        (0, 0, "exited", "0", Err(Refuse::ExitRecord)),
        (4, 0, "exited", "0", Err(Refuse::ExitRecord)),
    ] {
        let mut f = Fixture::role2();
        f.exec_main(MAIN_PID, 2000, 5000, code, status);
        f.set("EXIT_CODE", exit_code);
        f.set("EXIT_STATUS", exit_status);
        assert_eq!(
            f.outcome(),
            want,
            "{code} {status} {exit_code} {exit_status}"
        );
    }
}

#[test]
fn every_classic_signal_name_is_accepted() {
    let names = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2",
        "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG",
        "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
    ];
    for (i, name) in names.iter().enumerate() {
        let mut f = Fixture::role2();
        f.exec_main(MAIN_PID, 2000, 5000, 2, i as i32 + 1);
        f.set("EXIT_CODE", "killed");
        f.set("EXIT_STATUS", name);
        accepts(f, Token::StopCleanup);
    }
}

#[test]
fn a_reload_before_the_post_stop_spawn_is_accepted() {
    // The post-stop spawned after the reload, so U survives in PID 1's state.
    accepts(Fixture::role2(), Token::StopCleanup);
}

#[test]
fn a_reload_after_the_spawn_and_before_the_read_refuses() {
    // Deserialization keeps a command's index, path and argv only: U is gone.
    let mut f = Fixture::role2();
    let mut dropped = stop_post(0);
    dropped.pid = 0;
    f.w.bus
        .service("ExecStopPost", Val::StopPost(vec![dropped]));
    refuses(f, Refuse::ExecStopPost);
    let mut f = Fixture::role2();
    f.w.bus
        .service("ExecStopPost", Val::StopPost(vec![stop_post(0)]));
    refuses(f, Refuse::ExecStopPost);
}

#[test]
fn exec_stop_post_is_read_last_before_the_closing_round() {
    let (result, h) = Fixture::role2().run();
    assert_eq!(result, Ok(Token::StopCleanup));
    let reads = h.w.borrow().bus.reads();
    let n = reads.len();
    assert_eq!(
        &reads[n - 3..],
        ["ExecStopPost", "GetUnitByPIDFD", "InvocationID"]
    );
    assert_eq!(reads.iter().filter(|r| *r == "ExecStopPost").count(), 1);
    // Every other Role 2 fact was read before it.
    for name in [
        "Result",
        "RestartMode",
        "ExecMainPID",
        "ExecMainStartTimestampMonotonic",
        "ExecMainExitTimestampMonotonic",
        "ExecMainCode",
        "ExecMainStatus",
        "InactiveExitTimestampMonotonic",
        "MainPID",
        "ControlPID",
        "SubState",
    ] {
        let at = reads.iter().position(|r| r == name).unwrap();
        assert!(at < n - 3, "{name} read after ExecStopPost");
    }
}

#[test]
fn a_reload_after_the_read_is_not_detected_and_changes_nothing_entry_checked() {
    // The documented boundary: PID 1 restores the same invocation ID, and
    // every value entry checked was read before the reload.
    let mut f = Fixture::role2();
    f.w.bus.hook = Some(Box::new(|server, call, _| {
        if call.args.get(1).is_some_and(|p| p == b"ExecStopPost") {
            let reply = server.reply(call);
            let mut dropped = stop_post(0);
            dropped.pid = 0;
            server.service("ExecStopPost", Val::StopPost(vec![dropped]));
            return Action::Send(vec![reply]);
        }
        Action::Answer
    }));
    let h = accepts(f, Token::StopCleanup);
    assert!(matches!(
        h.w.borrow().bus.service_value("ExecStopPost"),
        Some(Val::StopPost(v)) if v[0].start_monotonic == 0
    ));
}
