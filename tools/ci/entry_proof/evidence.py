"""Decide every Proof 3 case from the guest's outside observations.

The guest driver reports PID 1's unit and command records, runtime and state
directory effects and `ptrace` syscall traces. This module checks the exact
fixed schema, then each case's verdict. Every accept needs independent
evidence that post-entry code ran. Every refusal needs exit status 3 AND
independent evidence that nothing after the entry ran. Exit status 3 alone
never passes (ADR 0101, "Refusal status"): `ExitCode::Config` is also 3.

Not producible by an unmodified `systemd 259.5` and `arxd.service`, and
therefore covered only by the offline vector tests in `crates/arx-entry`
(`cargo test -p arx-entry`) against recorded and synthetic PID 1 replies:

- a whole stale `ExecMain*` tuple from a prior activation (`X < I`);
- boundary equality `L == X`, `I == X`, `X == U`, and `I == 0` or `L == 0`;
- `RestartMode` other than `normal` (the unit sets no `RestartMode=`);
- the reversed manager order `["PATH=...", "LANG=C.UTF-8"]` and a missing
  `LANG` (`UnsetEnvironment` cannot remove the compile-time default);
- a `daemon-reload` after the post-stop spawn and before the `ExecStopPost`
  read (a race the guest cannot schedule), and the read order itself;
- a Role 1 vector in a post-stop and a Role 2 vector in a main process, and
  `MainPID`, `ControlPID`, `SubState` or subgroup mismatches under the unit;
- PID 1 itself adding `MAINPID`/`MAINPIDFDID` to a post-stop (decision A1);
  the live guest injects `MAINPIDFDID` through `Manager.SetEnvironment`
  instead. That call strips `MAINPID` itself (`sanitize_environment`,
  `src/core/manager.c`), so the guest proves the filter and starts nothing,
  and the entry's `MAINPID` refusal stays covered offline
  (`crates/arx-entry/src/tests/environment.rs`);
- a failed start with no main record (a failed `ExecStart` spawn, result
  `resources`), which needs a different binary or unit.
"""

import json
import re

if __package__:
    from .protocol import ProofError
else:
    from protocol import ProofError

SCHEMA = "arx-entry-proof/1"
ARXD = "/usr/local/libexec/arxcovo/arxd"
TAG = "--unit-abi=d2-2"
POST_ARGV = [ARXD, "service", "stop-cleanup", TAG]
UNIT_OBJECT = "/org/freedesktop/systemd1/unit/arxd_2eservice"
BASELINE = ["LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"]
CLD_EXITED, CLD_KILLED = 1, 2
LAYOUT = 7  # ExitCode::Layout: a provisioned-state failure after entry.
USAGE = 2  # `arxd: usage` from the ordinary dispatcher (`service/owner_cli.rs`).
SIGKILL = 9
EXIT_GROUP = 231
# Every syscall `crates/arx-entry/src/linux_raw.rs` can issue before handoff.
ENTRY_SYSCALLS = frozenset({0, 3, 5, 6, 7, 39, 41, 42, 46, 47, 52, 55, 102, 107, 217, 228, 257, 434})
# musl's static startup after `_start`: arch_prctl(ARCH_SET_FS), set_tid_address.
STARTUP_SYSCALLS = frozenset({158, 218})
# The driver records at most this many distinct syscall numbers; a full set may
# have dropped one, so it proves nothing about what did not run.
SYSCALL_SET_MAX = 256
# D2-2 C2: B1 (Role 3) and Role 4 run standalone under the proof, with no
# launch slot and no registration socket, so each body must refuse with this
# status after musl startup and before any of these: exec, fork or clone,
# socket traffic, the exec monitor, or a credential, filesystem or ownership
# change.
BODY_REFUSED_STATUS = 7
BODY_FORBIDDEN = frozenset({
    56, 57, 58, 59, 322, 435,           # clone, fork, vfork, execve, execveat, clone3
    41, 42, 43, 44, 45, 46, 47, 49, 50, 288,  # socket, connect, accept, send*, recv*, bind, listen, accept4
    298,                                # perf_event_open
    105, 106, 113, 114, 116, 117, 119, 122, 123, 126,  # set*id, setgroups, capset
    82, 83, 84, 86, 87, 88, 90, 92, 93, 94,  # rename, mkdir, rmdir, link, unlink, symlink, chmod, chown...
    258, 260, 263, 264, 265, 266, 268, 316,  # the *at forms of the same
})

LIFECYCLE = ("cold_start", "failed_start", "clean_stop", "crash_restart", "daemon_reload")
# The six ADR 0101 lifecycle cases and the activation that shows each.
CASES = {
    "cold_start": "cold_start", "failed_start": "failed_start", "clean_stop": "clean_stop",
    "crash": "crash_restart", "auto_restart": "crash_restart", "daemon_reload": "daemon_reload",
}
ENVIRONMENT = {
    "lang_altered": "LANG=C", "language": "LANGUAGE=en_US:en", "lc_all": "LC_ALL=C.UTF-8",
    "lc_ctype": "LC_CTYPE=C.UTF-8", "term": "TERM=linux", "colorterm": "COLORTERM=truecolor",
    "no_color": "NO_COLOR=1", "extra_entry": "ARX_PROOF_EXTRA=1", "mainpid": "MAINPID=1",
    "mainpidfdid": "MAINPIDFDID=1",
}
# Entries systemd 259.5 `Manager.SetEnvironment` removes before they reach the
# manager environment. The guest must observe the removal and start nothing.
FILTERED = frozenset({"mainpid"})
ACCEPT, REFUSE, ORDINARY, BODY_REFUSED = "accept", "refuse", "ordinary", "body_refused"
DIRECT = {
    "role1_outside_unit": REFUSE, "role2_outside_post_stop": REFUSE,
    "run_argv0_mismatch": REFUSE, "stop_cleanup_argv0_mismatch": REFUSE,
    "run_wrong_tag": REFUSE, "run_extra_argument": REFUSE,
    "b1_actor_missing_tag": REFUSE, "b1_actor_wrong_argv0": REFUSE,
    "b1_actor_environment": REFUSE, "b1_actor_extra_argument": REFUSE,
    "role4_exact": BODY_REFUSED, "test_actor_mixed": REFUSE, "test_bootstrap_mixed": REFUSE,
    "ordinary_dispatch": ORDINARY, "role3_exact": BODY_REFUSED, "b1_missing_tag": REFUSE,
    "b1_wrong_tag": REFUSE, "b1_extra_argument": REFUSE, "b1_wrong_argv0": REFUSE,
    "b1_environment": REFUSE,
}

# ---------------------------------------------------------------------------
# Exact schema


def _need(ok, label):
    if not ok:
        raise ProofError(label)


def _keys(value, keys, label):
    _need(type(value) is dict and set(value) == set(keys), label)


def _u64(value, label):
    _need(type(value) is int and 0 <= value < 1 << 64, label)


def _i32(value, label):
    _need(type(value) is int and -(1 << 31) <= value < 1 << 31, label)


def _text(value, label, limit=256):
    _need(type(value) is str and len(value) <= limit and re.fullmatch(r"[ -~]*", value) is not None, label)


def _texts(value, label, limit=64):
    _need(type(value) is list and len(value) <= limit, label)
    for item in value:
        _text(item, label)


def _flag(value, label):
    _need(type(value) is bool, label)


POST_KEYS = ("path", "argv", "pid", "start", "exit", "code", "status")
SNAPSHOT_KEYS = ("active", "sub", "result", "main_pid", "control_pid", "exec_main_pid",
                 "exec_main_code", "exec_main_status", "exec_main_start", "exec_main_exit",
                 "inactive_exit", "active_enter", "invocation", "restart_mode", "n_restarts", "stop_post")
ACTIVATION_KEYS = ("start_job", "complete", "reload_before", "reload_mid", "seen_running",
                   "endpoint_live", "endpoint_at_crash", "pre", "running", "crash", "restart",
                   "final", "endpoint_after", "activation_dirs_after", "state_changed")
TRACE_KEYS = ("exit", "signal", "count", "syscalls", "last", "exit_group_arg")


def _snapshot(s, label):
    _keys(s, SNAPSHOT_KEYS, label)
    for key in ("active", "sub", "result", "restart_mode"):
        _text(s[key], label, 32)
    for key in ("main_pid", "control_pid", "exec_main_pid", "exec_main_start", "exec_main_exit",
                "inactive_exit", "active_enter", "n_restarts"):
        _u64(s[key], label)
    for key in ("exec_main_code", "exec_main_status"):
        _i32(s[key], label)
    _need(type(s["invocation"]) is str and re.fullmatch(r"(?:[0-9a-f]{32})?", s["invocation"]), label)
    _need(type(s["stop_post"]) is list and len(s["stop_post"]) <= 4, label)
    for post in s["stop_post"]:
        _keys(post, POST_KEYS, label)
        _text(post["path"], label)
        _texts(post["argv"], label, 8)
        for key in ("pid", "start", "exit"):
            _u64(post[key], label)
        for key in ("code", "status"):
            _i32(post[key], label)


def _activation(a, label):
    _keys(a, ACTIVATION_KEYS, label)
    for key in ("start_job", "complete", "reload_before", "seen_running", "endpoint_live",
                "endpoint_after", "state_changed"):
        _flag(a[key], label)
    for key in ("reload_mid", "endpoint_at_crash"):
        _need(a[key] is None or type(a[key]) is bool, label)
    _u64(a["activation_dirs_after"], label)
    for key in ("pre", "final"):
        _snapshot(a[key], label)
    for key in ("running", "crash", "restart"):
        if a[key] is not None:
            _snapshot(a[key], label)


def _trace(t, label):
    _keys(t, TRACE_KEYS, label)
    for key in ("exit", "signal", "last", "exit_group_arg"):
        _need(t[key] is None or (type(t[key]) is int and 0 <= t[key] < 1 << 64), label)
    _u64(t["count"], label)
    _need(type(t["syscalls"]) is list and len(t["syscalls"]) <= SYSCALL_SET_MAX
          and all(type(n) is int and 0 <= n < 1 << 64 for n in t["syscalls"])
          and t["syscalls"] == sorted(set(t["syscalls"])), label)


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ProofError("summary duplicate key")
    return dict(pairs)


def _constant(_):
    raise ProofError("summary constant")


def parse(raw, nonce):
    """Decode the summary: ASCII JSON, no duplicate keys, exact fixed schema."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ProofError("summary encoding") from None
    try:
        summary = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_constant)
    except ProofError:
        raise
    except ValueError:
        raise ProofError("summary json") from None
    _keys(summary, ("schema", "nonce", "manager", "lifecycle", "environment", "direct"), "summary keys")
    _need(summary["schema"] == SCHEMA, "summary schema")
    _need(summary["nonce"] == nonce.hex(), "summary nonce")
    _keys(summary["manager"], ("baseline_environment", "unit_object"), "summary manager")
    _texts(summary["manager"]["baseline_environment"], "summary manager")
    _text(summary["manager"]["unit_object"], "summary manager")
    _keys(summary["lifecycle"], LIFECYCLE, "summary lifecycle")
    for name in LIFECYCLE:
        _activation(summary["lifecycle"][name], f"summary lifecycle {name}")
    _keys(summary["environment"], ENVIRONMENT, "summary environment")
    for name in ENVIRONMENT:
        row = summary["environment"][name]
        label = f"summary environment {name}"
        _keys(row, ("manager_environment", "activation", "restored_environment"), label)
        _texts(row["manager_environment"], label)
        _texts(row["restored_environment"], label)
        if row["activation"] is not None:
            _activation(row["activation"], label)
    _keys(summary["direct"], DIRECT, "summary direct")
    for name in DIRECT:
        _trace(summary["direct"][name], f"summary direct {name}")
    return summary


# ---------------------------------------------------------------------------
# Verdicts


class _Case:
    def __init__(self, label):
        self.label = label

    def need(self, ok, check):
        if not ok:
            raise ProofError(f"{self.label} {check}")


SNAPSHOTS = ("pre", "running", "crash", "restart", "final")


def _post(case, s, status):
    """Role 2 ran once with the exact unit vector and exited `status`."""
    case.need(len(s["stop_post"]) == 1, "role2-record")
    p = s["stop_post"][0]
    case.need(p["path"] == ARXD and p["argv"] == POST_ARGV, "role2-vector")
    case.need(p["pid"] > 0 and p["pid"] != s["exec_main_pid"] and 0 < p["start"] < p["exit"], "role2-record")
    case.need(p["code"] == CLD_EXITED and p["status"] == status, "role2-exit")
    return p


def _fresh(case, s, p):
    """The record PID 1 handed Role 2 had the accepted shape 0<I<X<U, 0<L<X<U."""
    i, l, x, u = s["inactive_exit"], s["exec_main_start"], s["exec_main_exit"], p["start"]
    case.need(s["exec_main_pid"] > 0, "role2-main-record")
    case.need(0 < i < x < u and 0 < l < x < u, "role2-freshness")


def _reset_post(case, s):
    """PID 1 reset the post-stop record at this activation's service_start."""
    case.need(len(s["stop_post"]) == 1, "role2-record")
    p = s["stop_post"][0]
    case.need(p["path"] == ARXD and p["argv"] == POST_ARGV, "role2-vector")
    case.need(p["pid"] == 0 and p["start"] == 0 and p["exit"] == 0, "role2-reset")


def _running(case, r, pre):
    """Role 1 passed entry: PID 1 saw READY=1 from the exact main process."""
    case.need(r is not None, "role1-ready")
    case.need(r["active"] == "active" and r["sub"] == "running" and r["result"] == "success", "role1-ready")
    case.need(r["main_pid"] > 0 and r["exec_main_pid"] == r["main_pid"] and r["control_pid"] == 0,
              "role1-main")
    # exec_status_start() zeroes the record at spawn: a live main has no exit.
    case.need(r["exec_main_start"] > 0 and r["exec_main_exit"] == 0 and r["exec_main_code"] == 0
              and r["exec_main_status"] == 0, "role1-main")
    case.need(len(r["invocation"]) == 32 and r["invocation"] != pre["invocation"], "invocation")
    case.need(r["inactive_exit"] > pre["exec_main_exit"] and r["inactive_exit"] > 0, "activation-floor")
    case.need(r["exec_main_start"] > pre["exec_main_exit"] and r["exec_main_pid"] != pre["exec_main_pid"],
              "fresh-main")
    # PID 1's own record of READY: it entered active after this main spawned
    # and after this activation left inactive, whatever the polls saw.
    case.need(r["active_enter"] > r["exec_main_start"] and r["active_enter"] > r["inactive_exit"], "role1-ready")
    _reset_post(case, r)


def _fresh_start(case, r, pre):
    """A driver StartUnit (not an automatic restart) flushes NRestarts."""
    _running(case, r, pre)
    case.need(r["n_restarts"] == 0, "restart-count")


def _no_ready(case, a, pre, f):
    """No READY in this activation: none polled and none recorded by PID 1."""
    return (not a["seen_running"] and a["running"] is None and a["crash"] is None and a["restart"] is None
            and not a["endpoint_live"] and f["active_enter"] == pre["active_enter"]
            and f["active_enter"] < f["inactive_exit"])


def _clean_final(case, a, r):
    """The final record is the same main record `r` showed, cleanly stopped."""
    f = a["final"]
    case.need(f["active"] == "inactive" and f["sub"] == "dead" and f["result"] == "success", "final-state")
    case.need(f["main_pid"] == 0 and f["control_pid"] == 0, "final-state")
    # A unit PID 1 collected and reloaded reads back blank: no invocation, no
    # main record. Every field of the main record must be the running one.
    case.need(f["invocation"] == r["invocation"] and f["exec_main_pid"] == r["exec_main_pid"] == r["main_pid"] > 0
              and f["exec_main_start"] == r["exec_main_start"] > 0 and f["inactive_exit"] == r["inactive_exit"]
              and f["active_enter"] == r["active_enter"] and f["n_restarts"] == r["n_restarts"],
              "same-activation")
    case.need(f["exec_main_code"] == CLD_EXITED and f["exec_main_status"] == 0
              and f["exec_main_exit"] > f["active_enter"], "role1-exit")
    _fresh(case, f, _post(case, f, 0))
    # Post-entry effects of both roles: the ordinary endpoint was published
    # while running, the store was written, and Role 2's cleanup retired the
    # endpoint and the activation directory.
    case.need(a["endpoint_live"] and a["state_changed"], "post-entry-effects")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0, "role2-cleanup")


def _settled(case, a):
    case.need(a["start_job"] and a["complete"], "settled")
    # The unit sets no RestartMode=: every record PID 1 reports is `normal`.
    case.need(all(a[key] is None or a[key]["restart_mode"] == "normal" for key in SNAPSHOTS), "restart-mode")


def _cold_start(a):
    case = _Case("lifecycle cold_start")
    _settled(case, a)
    pre = a["pre"]
    # First activation since boot: PID 1 has never left inactive for the unit.
    case.need(pre["invocation"] == "" and pre["inactive_exit"] == 0 and pre["active_enter"] == 0
              and pre["n_restarts"] == 0 and pre["exec_main_pid"] == 0 and pre["exec_main_start"] == 0,
              "first-activation")
    case.need(a["seen_running"], "role1-ready")
    case.need(a["crash"] is None and a["restart"] is None, "same-activation")
    _fresh_start(case, a["running"], pre)
    _clean_final(case, a, a["running"])


def _failed_start(a):
    case = _Case("lifecycle failed_start")
    _settled(case, a)
    pre, f = a["pre"], a["final"]
    case.need(_no_ready(case, a, pre, f), "pre-ready")
    case.need(f["active"] == "failed" and f["sub"] == "failed" and f["result"] == "exit-code", "final-state")
    case.need(f["invocation"] != pre["invocation"] and len(f["invocation"]) == 32, "invocation")
    case.need(f["inactive_exit"] > pre["exec_main_exit"], "activation-floor")
    case.need(f["exec_main_start"] > pre["exec_main_exit"] and f["exec_main_pid"] != pre["exec_main_pid"],
              "fresh-main")
    # Exit 7 is ExitCode::Layout from `run_installed`: the entry exits only 3.
    case.need(f["exec_main_code"] == CLD_EXITED and f["exec_main_status"] == LAYOUT, "role1-exit")
    case.need(f["main_pid"] == 0 and f["control_pid"] == 0, "final-state")
    _fresh(case, f, _post(case, f, LAYOUT))
    case.need(f["n_restarts"] == pre["n_restarts"] == 0, "restart-prevented")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0, "no-endpoint")


def _clean_stop(a):
    case = _Case("lifecycle clean_stop")
    _settled(case, a)
    case.need(a["seen_running"], "role1-ready")
    case.need(a["crash"] is None and a["restart"] is None, "same-activation")
    _fresh_start(case, a["running"], a["pre"])
    _clean_final(case, a, a["running"])


def _crash_restart(a):
    crash = _Case("lifecycle crash")
    _settled(crash, a)
    r, c = a["running"], a["crash"]
    _fresh_start(crash, r, a["pre"])
    crash.need(c is not None and c["active"] == "activating" and c["sub"] == "auto-restart",
               "auto-restart-state")
    crash.need(c["result"] == "signal" and c["exec_main_code"] == CLD_KILLED
               and c["exec_main_status"] == SIGKILL and c["exec_main_exit"] > r["active_enter"], "role1-killed")
    crash.need(c["exec_main_pid"] == r["exec_main_pid"] == r["main_pid"]
               and c["exec_main_start"] == r["exec_main_start"] and c["invocation"] == r["invocation"]
               and c["active_enter"] == r["active_enter"] and c["n_restarts"] == r["n_restarts"]
               and c["main_pid"] == 0 and c["control_pid"] == 0, "same-activation")
    p = _post(crash, c, 0)
    # Role 2 ran in stop-post, before PID 1 left `*-before-auto-restart`, so
    # the `I` it read is the running one (ADR 0101, "Activation floor").
    _fresh(crash, {**c, "inactive_exit": r["inactive_exit"]}, p)
    # Entering `auto-restart` (activating) under RestartMode=normal then
    # refreshed `I` past the crash and the post-stop.
    crash.need(c["inactive_exit"] > r["inactive_exit"] and c["inactive_exit"] > c["exec_main_exit"]
               and c["inactive_exit"] >= p["exit"], "refreshed-floor")
    crash.need(a["endpoint_live"] and a["endpoint_at_crash"] is False, "role2-cleanup")

    restart = _Case("lifecycle auto_restart")
    n = a["restart"]
    restart.need(a["seen_running"], "role1-ready")
    _running(restart, n, c)
    restart.need(n["n_restarts"] == c["n_restarts"] + 1 == 1, "restart-count")
    # auto-restart -> start stays activating: the refreshed `I` is kept.
    restart.need(n["inactive_exit"] == c["inactive_exit"], "refreshed-floor")
    restart.need(n["main_pid"] != c["exec_main_pid"] and n["exec_main_start"] > p["exit"], "new-main")
    _clean_final(restart, a, n)


def _daemon_reload(a):
    case = _Case("lifecycle daemon_reload")
    _settled(case, a)
    case.need(a["reload_before"] is True and a["reload_mid"] is True, "reload")
    case.need(a["seen_running"], "role1-ready")
    case.need(a["crash"] is None and a["restart"] is None, "same-activation")
    _fresh_start(case, a["running"], a["pre"])
    # The reload between READY and cleanup keeps I, the invocation ID and the
    # whole main record (PID 1 serializes the unit; nothing collects it).
    _clean_final(case, a, a["running"])


def _merge(baseline, entry):
    key = entry.split("=", 1)[0] + "="
    merged = [item for item in baseline if not item.startswith(key)]
    return sorted(merged + [entry])


def _environment(name, row, injected):
    case = _Case(f"environment {name}")
    case.need(sorted(row["manager_environment"]) == _merge(BASELINE, injected)
              and injected in row["manager_environment"], "injected")
    case.need(row["restored_environment"] == BASELINE, "restored")
    a = row["activation"]
    case.need(a is not None, "activation")
    _settled(case, a)
    pre, f = a["pre"], a["final"]
    case.need(f["invocation"] != pre["invocation"] and len(f["invocation"]) == 32, "invocation")
    case.need(f["active"] == "failed" and f["sub"] == "failed" and f["result"] == "exit-code"
              and f["main_pid"] == 0 and f["control_pid"] == 0, "final-state")
    case.need(f["exec_main_code"] == CLD_EXITED and f["exec_main_status"] == 3, "role1-exit")
    case.need(f["inactive_exit"] > pre["exec_main_exit"], "activation-floor")
    case.need(f["exec_main_start"] > pre["exec_main_exit"] and f["exec_main_pid"] != pre["exec_main_pid"],
              "fresh-main")
    # The same record shape passes in the lifecycle cases; only the injected
    # entry differs, and both roles refused it.
    _fresh(case, f, _post(case, f, 3))
    # Zero post-entry effect: no READY, endpoint, activation directory or
    # store write, and no restart (status 3 is in RestartPreventExitStatus).
    case.need(_no_ready(case, a, pre, f), "role1-effects")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0 and not a["state_changed"],
              "post-entry-effects")
    case.need(f["n_restarts"] == pre["n_restarts"] == 0, "restart-prevented")


def _filtered(name, row, injected):
    """PID 1 removed the entry in SetEnvironment, so the guest started nothing."""
    case = _Case(f"environment {name}")
    key = injected.split("=", 1)[0] + "="
    case.need(row["manager_environment"] == BASELINE
              and not any(entry.startswith(key) for entry in row["manager_environment"]), "filtered")
    case.need(row["activation"] is None, "not-started")
    case.need(row["restored_environment"] == BASELINE, "restored")


def _direct(name, t, expected):
    case = _Case(f"direct {name}")
    case.need(t["signal"] is None and t["exit"] is not None and 0 < t["count"] <= 1 << 20
              and len(t["syscalls"]) <= t["count"], "exit")
    calls = set(t["syscalls"])
    case.need(t["last"] == EXIT_GROUP and EXIT_GROUP in calls and t["exit_group_arg"] == t["exit"], "exit-group")
    if expected == REFUSE:
        # Only the entry's raw syscalls ran before exit_group(3): no musl
        # startup, TLS, allocator or Rust runtime after the entry.
        case.need(t["exit"] == 3, "refusal-status")
        case.need(calls <= ENTRY_SYSCALLS | {EXIT_GROUP} and t["count"] <= 4096, "post-entry-effects")
        return
    if expected == BODY_REFUSED:
        # The entry accepted the exact vector and the standalone body refused:
        # both documented musl startup markers ran after the entry (either one
        # alone could be the entry's own call), then exactly 7 through
        # exit_group(7), never 0, 3 or a panic, and a set the driver did not
        # saturate shows none of the body's effects.
        case.need(STARTUP_SYSCALLS <= calls, "post-entry-startup")
        case.need(len(t["syscalls"]) < SYSCALL_SET_MAX, "saturated-syscalls")
        case.need(t["exit"] == BODY_REFUSED_STATUS, "body-refused-status")
        case.need(not calls & BODY_FORBIDDEN, "body-effects")
        return
    case.need(calls & STARTUP_SYSCALLS, "post-entry-startup")
    if expected == ACCEPT:
        case.need(t["exit"] == 0, "accept-status")
    else:
        # Past the entry, the ordinary dispatcher rejects `service bogus`
        # with its usage status, never 3 or a panic.
        case.need(t["exit"] == USAGE, "ordinary-status")


# New invocation IDs each activation acquires: one per driver StartUnit, and
# the automatic restart's own in `crash_restart`.
NEW_INVOCATIONS = {"crash_restart": 2}


def _chain(summary):
    """Every activation in the driver's order, as (label, name, activation).

    `entry_driver.rs` runs the five lifecycle activations, then each
    environment row in `ENVIRONMENT` order; a filtered row starts nothing.
    """
    rows = [(f"lifecycle {name}", name, summary["lifecycle"][name]) for name in LIFECYCLE]
    rows += [(f"environment {name}", name, summary["environment"][name]["activation"])
             for name in ENVIRONMENT if name not in FILTERED]
    return rows


def _continuity(chain):
    """Each activation began where the previous one ended.

    The driver samples `pre` before `ResetFailedUnit`, any reload and
    `StartUnit`, and the previous `final` after it settled. Between the two
    it only renames `/var/lib/arxcovo` around `failed_start` and changes the
    manager environment between environment rows: neither touches a property
    PID 1 reports for the unit, and the driver unit's reference keeps the
    unit loaded. So every field of `pre` is the previous `final`: a case
    copied from another activation, or replayed out of order, cannot fit.
    """
    for (_, _, previous), (label, _, current) in zip(chain, chain[1:]):
        _need(current["pre"] == previous["final"], f"{label} continuity")


def _distinct_invocations(chain):
    """Every activation acquired its own new invocation IDs, none reused."""
    seen, expected = set(), 0
    for _, name, a in chain:
        count = NEW_INVOCATIONS.get(name, 1)
        ids = {a[key]["invocation"] for key in ("running", "crash", "restart", "final") if a[key] is not None}
        _need(len(ids) == count and a["pre"]["invocation"] not in ids
              and all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids), "activations invocation-distinct")
        seen |= ids
        expected += count
    _need(len(seen) == expected, "activations invocation-distinct")


def evaluate(summary):
    """Return fixed verdict labels, or raise ProofError naming the failed check."""
    manager = summary["manager"]
    _need(manager["unit_object"] == UNIT_OBJECT, "manager unit-object")
    _need(manager["baseline_environment"] == BASELINE, "manager baseline-environment")
    life = summary["lifecycle"]
    _cold_start(life["cold_start"])
    _failed_start(life["failed_start"])
    _clean_stop(life["clean_stop"])
    _crash_restart(life["crash_restart"])
    _daemon_reload(life["daemon_reload"])
    for name, injected in ENVIRONMENT.items():
        (_filtered if name in FILTERED else _environment)(name, summary["environment"][name], injected)
    chain = _chain(summary)
    _continuity(chain)
    _distinct_invocations(chain)
    for name, expected in DIRECT.items():
        _direct(name, summary["direct"][name], expected)
    return {
        "lifecycle": {case: "pass" for case in CASES},
        "environment": {name: "filtered" if name in FILTERED else "refused" for name in ENVIRONMENT},
        "direct": {name: DIRECT[name] for name in DIRECT},
        "locale_baseline": "accepted",
    }
