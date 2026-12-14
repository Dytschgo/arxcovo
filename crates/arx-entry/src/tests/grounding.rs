//! Role grounding against PID 1 (ADR 0101, "Role and freshness grounding"):
//! a Role 1 vector must be the unit's main process in `start`, a Role 2
//! vector its control process in `stop-post`.

use std::vec;

use super::dbus::Val;
use super::{Fixture, PID, UNIT_CGROUP, refuses, s, stop_post, strings};
use crate::refuse::Refuse;

/// Make a Role 1 fixture's PID 1 state that of a post-stop.
fn post_stop_state(f: &mut Fixture) {
    let b = &mut f.w.bus;
    b.service("MainPID", Val::U(0));
    b.service("ControlPID", Val::U(PID as u32));
    b.unit("SubState", s("stop-post"));
}

#[test]
fn role1_vector_in_a_post_stop_refuses() {
    // The real post-stop environment carries SERVICE_RESULT.
    let mut f = Fixture::role2();
    f.argv[2] = b"run".to_vec();
    refuses(f, Refuse::KeyNotAllowed);
    // A Role 1 environment in the post-stop's `.control` subgroup.
    let mut f = Fixture::role1();
    f.w.file(
        "/proc/self/cgroup",
        std::format!("0::{UNIT_CGROUP}/.control\n").as_bytes(),
    );
    refuses(f, Refuse::CgroupLeaf);
    // Even in the main subgroup, PID 1 says this PID is the control process.
    let mut f = Fixture::role1();
    post_stop_state(&mut f);
    refuses(f, Refuse::MainPidMismatch);
}

#[test]
fn role2_vector_in_a_main_process_refuses() {
    // The main process's environment has NOTIFY_SOCKET and no SERVICE_RESULT.
    let mut f = Fixture::role1();
    f.argv[2] = b"stop-cleanup".to_vec();
    refuses(f, Refuse::KeyNotAllowed);
    // A Role 2 environment in the main `supervisor` subgroup.
    let mut f = Fixture::role2();
    f.w.file(
        "/proc/self/cgroup",
        std::format!("0::{UNIT_CGROUP}/supervisor\n").as_bytes(),
    );
    refuses(f, Refuse::CgroupLeaf);
    // PID 1 says this PID is the main process.
    let mut f = Fixture::role2();
    f.w.bus.service("MainPID", Val::U(PID as u32));
    f.w.bus.service("ControlPID", Val::U(0));
    refuses(f, Refuse::MainPidMismatch);
}

#[test]
fn main_pid_mismatches_refuse() {
    for main in [0, 1, PID as u32 + 1] {
        let mut f = Fixture::role1();
        f.w.bus.service("MainPID", Val::U(main));
        refuses(f, Refuse::MainPidMismatch);
    }
    for main in [1, PID as u32, 4100] {
        let mut f = Fixture::role2();
        f.w.bus.service("MainPID", Val::U(main));
        refuses(f, Refuse::MainPidMismatch);
    }
}

#[test]
fn control_pid_mismatches_refuse() {
    for control in [1, PID as u32, 77] {
        let mut f = Fixture::role1();
        f.w.bus.service("ControlPID", Val::U(control));
        refuses(f, Refuse::ControlPidMismatch);
    }
    for control in [0, 1, PID as u32 - 1] {
        let mut f = Fixture::role2();
        f.w.bus.service("ControlPID", Val::U(control));
        refuses(f, Refuse::ControlPidMismatch);
    }
}

#[test]
fn sub_state_mismatches_refuse() {
    for state in [
        "running",
        "stop-post",
        "start-post",
        "start-pre",
        "dead",
        "start ",
    ] {
        let mut f = Fixture::role1();
        f.w.bus.unit("SubState", s(state));
        refuses(f, Refuse::SubState);
    }
    for state in [
        "stop",
        "stop-sigterm",
        "start",
        "running",
        "final-sigterm",
        "dead",
    ] {
        let mut f = Fixture::role2();
        f.w.bus.unit("SubState", s(state));
        refuses(f, Refuse::SubState);
    }
}

#[test]
fn subgroup_mismatches_refuse() {
    for leaf in ["supervisor2", "control", ".control/x", "payload"] {
        let mut f = Fixture::role1();
        f.w.file(
            "/proc/self/cgroup",
            std::format!("0::{UNIT_CGROUP}/{leaf}\n").as_bytes(),
        );
        refuses(f, Refuse::CgroupLeaf);
        let mut f = Fixture::role2();
        f.w.file(
            "/proc/self/cgroup",
            std::format!("0::{UNIT_CGROUP}/{leaf}\n").as_bytes(),
        );
        refuses(f, Refuse::CgroupLeaf);
    }
    // The subgroup of another unit.
    let mut f = Fixture::role1();
    f.w.file(
        "/proc/self/cgroup",
        b"0::/system.slice/other.service/supervisor\n",
    );
    refuses(f, Refuse::MemoryPressureWatchValue);
    let mut f = Fixture::role1();
    f.w.file(
        "/proc/self/cgroup",
        b"0::/system.slice/other.service/supervisor\n",
    );
    f.remove("MEMORY_PRESSURE_WATCH");
    f.remove("MEMORY_PRESSURE_WRITE");
    f.w.bus.service("MemoryPressureWatch", s("skip"));
    refuses(f, Refuse::ControlGroup);
}

#[test]
fn unit_settings_are_pinned() {
    for mut f in [Fixture::role1(), Fixture::role2()] {
        f.w.bus.service("User", s("root"));
        refuses(f, Refuse::DbusUser);
    }
    for dirs in [&[][..], &["arxcovo", "other"][..], &["arxcovo2"][..]] {
        let mut f = Fixture::role1();
        f.w.bus.service("RuntimeDirectory", strings(dirs));
        refuses(f, Refuse::DbusRuntimeDirectory);
    }
    for access in ["all", "exec", "none", ""] {
        let mut f = Fixture::role2();
        f.w.bus.service("NotifyAccess", s(access));
        refuses(f, Refuse::NotifyAccess);
    }
}

#[test]
fn role1_exec_main_record_must_be_this_running_process() {
    for (pid, start, exit) in [
        (PID as u32 + 1, 900_000, 0),
        (PID as u32, 0, 0),
        (PID as u32, 900_000, 1),
    ] {
        let mut f = Fixture::role1();
        f.w.bus.service("ExecMainPID", Val::U(pid));
        f.w.bus
            .service("ExecMainStartTimestampMonotonic", Val::T(start));
        f.w.bus
            .service("ExecMainExitTimestampMonotonic", Val::T(exit));
        refuses(f, Refuse::ExecMainRecord);
    }
}

#[test]
fn role2_result_must_match_service_result() {
    let mut f = Fixture::role2();
    f.w.bus.service("Result", s("success"));
    refuses(f, Refuse::ResultMismatch);
    let mut f = Fixture::role2();
    f.set("SERVICE_RESULT", "signal");
    refuses(f, Refuse::ResultMismatch);
}

#[test]
fn role2_exec_stop_post_must_be_this_one_pinned_command() {
    let mut cases = vec![];
    cases.push(vec![]);
    cases.push(vec![stop_post(6000), stop_post(6000)]);
    let mut wrong = stop_post(6000);
    wrong.path = "/usr/local/libexec/arxcovo/arxd2".into();
    cases.push(vec![wrong]);
    for argv in [
        &["/usr/local/libexec/arxcovo/arxd", "service", "stop-cleanup"][..],
        &[
            "/usr/local/libexec/arxcovo/arxd",
            "service",
            "stop-cleanup",
            "--unit-abi=d2-2",
            "x",
        ][..],
        &["arxd", "service", "stop-cleanup", "--unit-abi=d2-2"][..],
        &[
            "/usr/local/libexec/arxcovo/arxd",
            "service",
            "run",
            "--unit-abi=d2-2",
        ][..],
    ] {
        let mut wrong = stop_post(6000);
        wrong.argv = argv.iter().map(|a| (*a).into()).collect();
        cases.push(vec![wrong]);
    }
    let mut wrong = stop_post(6000);
    wrong.ignore = true;
    cases.push(vec![wrong]);
    let mut wrong = stop_post(6000);
    wrong.pid = 4100;
    cases.push(vec![wrong]);
    let mut wrong = stop_post(6000);
    wrong.exit_monotonic = 7000;
    cases.push(vec![wrong]);
    for entries in cases {
        let mut f = Fixture::role2();
        f.w.bus
            .service("ExecStopPost", Val::StopPost(entries.clone()));
        refuses(f, Refuse::ExecStopPost);
    }
}
