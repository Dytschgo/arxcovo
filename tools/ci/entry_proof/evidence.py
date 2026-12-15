"""Decide every Proof 3 case from the guest's outside observations.

The guest driver reports PID 1's unit, job and command records, runtime and
state directory effects, the activation receipt, an inotify publication
watch, `ptrace` syscall traces, the item 3 thread inspection and, in boot B,
the lookup's exchange syscalls. Two boots (ADR 0101 D2-3 item 6, Option P2-A)
differ only in the account image: boot A (agreement, primary gid 1072) runs
the whole lifecycle and boot B (disagreement, 1073) one activation. This
module checks the exact fixed schema of each, then every verdict; nothing
passes unless both boots pass. Every accept needs independent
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

import hashlib
import json
import re

if __package__:
    from .protocol import ProofError
else:
    from protocol import ProofError

SCHEMA = "arx-entry-proof/2"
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

# The activation receipt (`service/post_stop_receipt.rs`): the one state file
# an activation may change, verified by content instead of fingerprinted.
RECEIPT_MAX = 256
# Item 3 (ADR 0101 D2-3): the serving main process's seccomp filter
# (`service/supervisor_seccomp.rs`), its bounding set, and the held subset
# CAP_CHOWN | CAP_SETGID | CAP_SETUID once CAP_SETPCAP is dropped.
FILTER_LEN = 26
FILTER_SHA256 = "ffd637ed5acc84ff3b3e3214b7a58cffeb11711092fe929b1d470b2de32ab756"
CAP_BOUND = 0x1C1
CAP_HELD = 0xC1
CAP_SYS_ADMIN = 1 << 21
CAP_SYS_PTRACE = 1 << 19
ENOENT = -2
# The two account views: the bound owner `fixture` (uid 1061) with primary
# gid 1072 (boot A, agreement) or 1073 (boot B, disagreement), supplementary
# `extra` 1074, an empty `sudo` 27 and no `wheel`
# (`paired_nss/account_images.py`). The observer is `arx-observer` 981.
PHASE_GID = {"A": 1072, "B": 1073}
OWNER_UID = 1061
EXTRA_GID = 1074
SUDO_GID = 27
OBSERVER_ID = 981
LOOKUP_OBJECT = "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice"
# account_codec.rs, exact fixture request and changed reply. The latter
# includes both passwd records, reverse and primary keys, "alternate",
# two group IDs, a present sudo group and an explicitly absent wheel.
REQUEST_BYTES = 107 + len("fixture")
REPLY_BYTES = REQUEST_BYTES + 2 * (12 + len("fixture") + len("/bin/sh")) + 8 + 15 + 23 + 12
CHECK_BUDGET_US = 30_000_000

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
ACTIVATION_KEYS = ("start_job", "job", "complete", "reload_before", "reload_mid", "seen_running",
                   "endpoint_live", "endpoint_at_crash", "pre", "running", "serving", "restarted_serving", "crash", "crash_receipt", "restart",
                   "final", "endpoint_after", "activation_dirs_after", "published", "watch",
                   "runtime_entries", "receipt_before", "receipt", "committing", "state_changed")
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
                "endpoint_after", "published", "watch", "committing", "state_changed"):
        _flag(a[key], label)
    for key in ("reload_mid", "endpoint_at_crash"):
        _need(a[key] is None or type(a[key]) is bool, label)
    _u64(a["activation_dirs_after"], label)
    if a["job"] is not None:
        _text(a["job"], label, 32)
    if a["runtime_entries"] is not None:
        _u64(a["runtime_entries"], label)
    for key in ("receipt_before", "receipt", "crash_receipt"):
        _receipt(a[key], label)
    for key in ("serving", "restarted_serving"):
        if a[key] is not None:
            _serving(a[key], label)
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


def _i64(value, label):
    _need(type(value) is int and -(1 << 63) <= value < 1 << 63, label)


def _ints(value, label, limit=256):
    _need(type(value) is list and len(value) <= limit, label)
    for item in value:
        _u64(item, label)


def _receipt(value, label):
    _need(value is None or (type(value) is str and len(value) <= RECEIPT_MAX
                            and re.fullmatch(r"[ -~\n]*", value) is not None), label)


THREAD_KEYS = ("tid", "seccomp", "filters", "nnp", "cap_inh", "cap_prm", "cap_eff", "cap_bnd",
               "cap_amb", "filter_len", "filter", "next")


def _serving(s, label):
    _keys(s, ("attempts", "census", "census_after", "threads"), label)
    _u64(s["attempts"], label)
    _ints(s["census"], label)
    _ints(s["census_after"], label)
    _need(type(s["threads"]) is list and len(s["threads"]) <= 256, label)
    for t in s["threads"]:
        _keys(t, THREAD_KEYS, label)
        for key in ("tid", "cap_inh", "cap_prm", "cap_eff", "cap_bnd", "cap_amb"):
            _u64(t[key], label)
        for key in ("seccomp", "filters", "nnp", "filter_len", "next"):
            _i64(t[key], label)
        _need(type(t["filter"]) is str and len(t["filter"]) <= 64 * 16
              and re.fullmatch(r"(?:[0-9a-f]{16})*", t["filter"]) is not None, label)


TRACER_KEYS = ("seccomp", "nnp", "cap_eff", "securebits", "ptrace_scope", "seccomp_filter",
               "checkpoint_restore")


def _tracer(t, label):
    _keys(t, TRACER_KEYS, label)
    for key in ("seccomp", "nnp", "securebits"):
        _i64(t[key], label)
    _u64(t["cap_eff"], label)
    _need(t["ptrace_scope"] is None or (type(t["ptrace_scope"]) is int and 0 <= t["ptrace_scope"] < 16), label)
    _flag(t["seccomp_filter"], label)
    _flag(t["checkpoint_restore"], label)


LOOKUP_KEYS = ("active", "sub", "result", "main_pid", "exec_main_start", "active_enter",
               "inactive_exit", "invocation", "n_restarts", "restart")


def _lookup(s, label):
    _keys(s, LOOKUP_KEYS, label)
    for key in ("active", "sub", "result", "restart"):
        _text(s[key], label, 32)
    for key in ("main_pid", "exec_main_start", "active_enter", "inactive_exit", "n_restarts"):
        _u64(s[key], label)
    _need(type(s["invocation"]) is str and re.fullmatch(r"(?:[0-9a-f]{32})?", s["invocation"]), label)


CONNECTION_KEYS = ("fd", "accepted", "recv", "recv_calls", "sent", "send_calls", "sent_at",
                   "shutdown_at", "closed_at", "request_eof", "client_tid", "client_fd",
                   "received", "received_at", "eof_at", "rechecks", "client_closed_at")
EXCHANGE_KEYS = ("candidate", "census", "attempts", "threads_seen", "stops", "unknown",
                 "client_teardown_esrch", "lost", "overflow", "detached", "connections")


def _exchange(x, label):
    _keys(x, EXCHANGE_KEYS, label)
    _ints(x["census"], label)
    for key in ("candidate", "attempts", "threads_seen", "stops", "unknown", "client_teardown_esrch"):
        _u64(x[key], label)
    for key in ("lost", "overflow", "detached"):
        _flag(x[key], label)
    _need(type(x["connections"]) is list and len(x["connections"]) <= 16, label)
    for c in x["connections"]:
        _keys(c, CONNECTION_KEYS, label)
        for key in CONNECTION_KEYS:
            _u64(c[key], label)


def _membership(value, label):
    _need(value is None or (type(value) is dict and set(value) == {"gid", "members", "member"}), label)
    if value is not None:
        _u64(value["gid"], label)
        _u64(value["members"], label)
        _flag(value["member"], label)


def _nss(text, label):
    """The observer's own JSON line, decoded with the same strict rules."""
    _need(type(text) is str and len(text) <= 16 * 1024, label)
    view = _decode(text, label)
    _keys(view, ("forward", "reverse", "primary_group", "groups", "sudo", "wheel", "credentials"), label)
    _keys(view["forward"], ("uid", "gid"), label)
    for key in ("uid", "gid"):
        _u64(view["forward"][key], label)
    reverse = view["reverse"]
    _need(reverse is None or (type(reverse) is dict and set(reverse) == {"uid", "gid", "same_login"}), label)
    if reverse is not None:
        _u64(reverse["uid"], label)
        _u64(reverse["gid"], label)
        _flag(reverse["same_login"], label)
    for key in ("primary_group", "sudo", "wheel"):
        _membership(view[key], label)
    _ints(view["groups"], label)
    c = view["credentials"]
    _keys(c, ("uid", "gid", "groups", "nnp", "cap_eff"), label)
    for key in ("uid", "gid", "groups"):
        _ints(c[key], label, 64)
    _u64(c["nnp"], label)
    _need(type(c["cap_eff"]) is str and re.fullmatch(r"[0-9a-f]{16}", c["cap_eff"]) is not None, label)
    return view


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ProofError("summary duplicate key")
    return dict(pairs)


def _constant(_):
    raise ProofError("summary constant")


def _decode(text, label):
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_constant)
    except ProofError:
        raise
    except (ValueError, RecursionError):
        raise ProofError(f"{label} json") from None


SUMMARY_KEYS = {
    "A": ("schema", "nonce", "phase", "boot_id", "tracer", "nss", "manager", "lookup", "lifecycle",
          "environment", "direct"),
    "B": ("schema", "nonce", "phase", "boot_id", "tracer", "nss", "manager", "lookup", "activation",
          "exchange"),
}
MANAGER_KEYS = ("baseline_environment", "unit_object", "secure_bits", "no_new_privileges",
                "capability_bounding_set", "ambient_capabilities")


def parse(raw, nonce, phase):
    """Decode one boot's summary: ASCII JSON, no duplicate keys, exact schema.

    `phase` is the boot the host attached ("A" control, "B" changed); the
    guest's own observed phase must match it.
    """
    _need(phase in SUMMARY_KEYS, "summary phase")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ProofError("summary encoding") from None
    summary = _decode(text, "summary")
    # The driver chose its boot from its own NSS observation; it must be the
    # image the host attached.
    _need(type(summary) is dict and summary.get("phase") == phase, "summary phase")
    _keys(summary, SUMMARY_KEYS[phase], f"summary {phase} keys")
    _need(summary["schema"] == SCHEMA, "summary schema")
    _need(summary["nonce"] == nonce.hex(), "summary nonce")
    _need(type(summary["boot_id"]) is str and re.fullmatch(r"[0-9a-f]{32}", summary["boot_id"]) is not None,
          "summary boot-id")
    _tracer(summary["tracer"], "summary tracer")
    summary["nss"] = _nss(summary["nss"], "summary nss")
    manager = summary["manager"]
    _keys(manager, MANAGER_KEYS, "summary manager")
    _texts(manager["baseline_environment"], "summary manager")
    _text(manager["unit_object"], "summary manager")
    for key in MANAGER_KEYS[2:]:
        _i64(manager[key], "summary manager")
    _keys(summary["lookup"], ("first", "last"), "summary lookup")
    for key in ("first", "last"):
        _lookup(summary["lookup"][key], "summary lookup")
    if phase == "B":
        _activation(summary["activation"], "summary activation")
        if summary["exchange"] is not None:
            _exchange(summary["exchange"], "summary exchange")
        return summary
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
            and a["endpoint_at_crash"] is None and not a["endpoint_live"] and f["active_enter"] == pre["active_enter"]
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
    case.need(a["endpoint_live"] and a["published"] and a["state_changed"], "post-entry-effects")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0
              and a["runtime_entries"] == 0, "role2-cleanup")
    case.need(a["job"] == "done", "start-job")


def _settled(case, a):
    case.need(a["start_job"] and a["complete"], "settled")
    # The publication watch held through cleanup, and no commit guard is left.
    case.need(a["watch"] and not a["committing"], "watch")
    # The unit sets no RestartMode=: every record PID 1 reports is `normal`.
    case.need(all(a[key] is None or a[key]["restart_mode"] == "normal" for key in SNAPSHOTS), "restart-mode")


def _cold_start(a):
    case = _Case("lifecycle cold_start")
    _settled(case, a)
    pre = a["pre"]
    # First activation since boot: PID 1 has never left inactive for the unit.
    case.need(pre["active"] == "inactive" and pre["sub"] == "dead" and pre["result"] == "success"
              and pre["main_pid"] == pre["control_pid"] == pre["exec_main_exit"] == 0
              and pre["invocation"] == "" and pre["inactive_exit"] == 0 and pre["active_enter"] == 0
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
    case.need(f["invocation"] not in (pre["invocation"], "0"*32) and len(f["invocation"]) == 32, "invocation")
    case.need(f["inactive_exit"] > pre["exec_main_exit"], "activation-floor")
    case.need(f["exec_main_start"] > pre["exec_main_exit"] and f["exec_main_pid"] != pre["exec_main_pid"],
              "fresh-main")
    # Exit 7 is ExitCode::Layout from `run_installed`: the entry exits only 3.
    case.need(f["exec_main_code"] == CLD_EXITED and f["exec_main_status"] == LAYOUT, "role1-exit")
    case.need(f["main_pid"] == 0 and f["control_pid"] == 0, "final-state")
    _fresh(case, f, _post(case, f, LAYOUT))
    case.need(f["n_restarts"] == pre["n_restarts"] == 0, "restart-prevented")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0 and not a["published"]
              and a["runtime_entries"] == 0, "no-endpoint")
    case.need(a["job"] == "failed", "start-job")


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
    case.need(f["invocation"] not in (pre["invocation"], "0"*32) and len(f["invocation"]) == 32, "invocation")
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
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0 and not a["state_changed"]
              and not a["published"] and a["runtime_entries"] == 0, "post-entry-effects")
    case.need(f["n_restarts"] == pre["n_restarts"] == 0, "restart-prevented")
    case.need(a["job"] == "failed", "start-job")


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


def done_receipt(boot_id, invocation, arxd_sha256):
    """The canonical `done` receipt (`post_stop_receipt.rs`, `Receipt::encode`)."""
    _need(all(int(v, 16) != 0 for v in (boot_id, invocation, arxd_sha256)), "zero receipt id")
    return f"v1\nphase=done\nboot_id={boot_id}\ninvocation={invocation}\ngeneration={arxd_sha256}\n"


SERVING = frozenset({"cold_start", "clean_stop", "crash_restart", "daemon_reload"})


def _receipts(chain, boot_id, arxd_sha256):
    """Each activation's receipt, in the driver's order.

    A serving activation leaves a fresh `done` naming this boot, its own final
    invocation and the running `arxd`. `failed_start` runs with the state
    directory withheld and sees none. Every refusal leaves the receipt it
    found. Each activation finds the receipt the previous one left.
    """
    last = None
    for label, name, a in chain:
        if name != "crash_restart":
            _need(a["crash_receipt"] is None, f"{label} crash-receipt")
        if name == "crash_restart":
            _need(a["crash_receipt"] == done_receipt(boot_id, a["crash"]["invocation"], arxd_sha256),
                  f"{label} crash-receipt")
        if name == "failed_start":
            _need(a["receipt_before"] is None and a["receipt"] is None, f"{label} receipt")
            continue
        _need(a["receipt_before"] == last, f"{label} receipt-continuity")
        if name in SERVING:
            _need(a["receipt"] == done_receipt(boot_id, a["final"]["invocation"], arxd_sha256),
                  f"{label} receipt")
        else:
            _need(a["receipt"] == a["receipt_before"], f"{label} receipt")
        last = a["receipt"]


def _item3(serving, main_pid):
    """Every thread of the serving main process, inspected while stopped."""
    case = _Case("item3 serving")
    case.need(serving is not None, "inspected")
    census = serving["census"]
    case.need(1 <= serving["attempts"] <= 3 and main_pid in census and min(census) > 1
              and census == sorted(set(census))
              and serving["census_after"] == census
              and [t["tid"] for t in serving["threads"]] == census, "stable-census")
    for t in serving["threads"]:
        case.need(t["seccomp"] == 2 and t["filters"] == 1 and t["nnp"] == 1, "filter-mode")
        case.need(t["filter_len"] == FILTER_LEN and len(t["filter"]) == FILTER_LEN * 16
                  and hashlib.sha256(bytes.fromhex(t["filter"])).hexdigest() == FILTER_SHA256,
                  "filter-content")
        case.need(t["next"] == ENOENT, "single-filter")
        case.need(t["cap_bnd"] == CAP_BOUND and t["cap_inh"] == 0 and t["cap_amb"] == 0, "bound")
        case.need(t["cap_eff"] & ~t["cap_prm"] == 0 and t["cap_prm"] & ~CAP_HELD == 0, "held")


def _manager_rights(manager):
    """PID 1's own record of the unit's rights (audited zero securebits)."""
    _need(manager["secure_bits"] == 0, "manager securebits")
    _need(manager["no_new_privileges"] == 1, "manager no-new-privileges")
    _need(manager["capability_bounding_set"] == CAP_BOUND, "manager bounding-set")
    _need(manager["ambient_capabilities"] == 0, "manager ambient")


def _tracer_ok(t, phase):
    """An unfiltered CAP_SYS_ADMIN tracer on a kernel with both features."""
    label = f"boot {phase} tracer"
    _need(t["nnp"] == 0 and t["seccomp"] == 0 and t["cap_eff"] & CAP_SYS_ADMIN and t["cap_eff"] & CAP_SYS_PTRACE,
          f"{label} unfiltered")
    _need(t["securebits"] == 0, f"{label} securebits")
    _need(t["ptrace_scope"] is None or t["ptrace_scope"] < 3, f"{label} ptrace-scope")
    _need(t["seccomp_filter"] is True, f"{label} CONFIG_SECCOMP_FILTER")
    _need(t["checkpoint_restore"] is True, f"{label} CONFIG_CHECKPOINT_RESTORE")


def _nss_view(view, phase):
    """The unprivileged default NSS view of the bound owner in this boot."""
    gid = PHASE_GID[phase]
    label = f"boot {phase} nss"
    _need(view["forward"] == {"uid": OWNER_UID, "gid": gid}, f"{label} forward")
    _need(view["reverse"] == {"uid": OWNER_UID, "gid": gid, "same_login": True}, f"{label} reverse")
    _need(view["primary_group"] == {"gid": gid, "members": 0, "member": False}, f"{label} primary-group")
    _need(view["groups"] == sorted({gid, EXTRA_GID}), f"{label} groups")
    _need(view["sudo"] == {"gid": SUDO_GID, "members": 0, "member": False} and view["wheel"] is None,
          f"{label} admin-groups")
    c = view["credentials"]
    _need(c["uid"] == [OBSERVER_ID] * 4 and c["gid"] == [OBSERVER_ID] * 4 and c["groups"] == []
          and c["nnp"] == 1 and c["cap_eff"] == "0" * 16, f"{label} unprivileged")


def _lookup_health(lookup, daemon_start, phase):
    """One lookup main process, READY before the daemon started, never replaced."""
    label = f"boot {phase} lookup"
    first, last = lookup["first"], lookup["last"]
    for s in (first, last):
        _need(s["active"] == "active" and s["sub"] == "running" and s["result"] == "success",
              f"{label} ready")
        _need(s["n_restarts"] == 0 and s["restart"] == "no", f"{label} restart")
    _need(first["main_pid"] > 1 and first["invocation"] != "0"*32
          and re.fullmatch(r"[0-9a-f]{32}", first["invocation"]) is not None
          and 0 < first["inactive_exit"] < first["active_enter"]
          and 0 < first["exec_main_start"] < first["active_enter"],
          f"{label} record")
    _need(all(last[key] == first[key] for key in
              ("main_pid", "exec_main_start", "active_enter", "inactive_exit", "invocation")),
          f"{label} replaced")
    _need(first["active_enter"] <= daemon_start, f"{label} before-daemon")


def _exchange_ok(x, f, lookup):
    """Require both halves of exactly one enrolled, completed seqpacket exchange.

    A send alone cannot distinguish a transport failure. The lookup accepts
    and reads the request and EOF, then sends one full reply and half-closes.
    The current daemon must receive that record and EOF on the same fd.
    Syscall exit stops on opposite threads can be reaped in either order.
    """
    case = _Case("boot B exchange")
    case.need(x is not None, "witnessed")
    case.need(x["detached"], "detached")
    start, end = f["exec_main_start"], f["exec_main_exit"]
    case.need(0 < start < end and end - start < CHECK_BUDGET_US, "not-timeout")
    labels = {"exit-code": "lost-exit", "signal": "lost-signal"}
    case.need(not x["lost"], labels.get(lookup["last"]["result"], "lost"))
    case.need(not x["overflow"], "overflow")
    case.need(x["unknown"] == 0, "unknown")
    case.need(x["stops"] >= 12, "stops")
    case.need(x["census"] == sorted(set(x["census"])) and lookup["first"]["main_pid"] in x["census"]
              and min(x["census"]) > 1 and 1 <= x["attempts"] <= 3
              and x["threads_seen"] > len(x["census"]), "census")
    case.need(x["candidate"] == f["exec_main_pid"] and x["candidate"] not in x["census"], "candidate")
    case.need(len(x["connections"]) == 1, "one-connection")
    c, = x["connections"]
    case.need(max(f["inactive_exit"], start) <= c["accepted"] <= c["request_eof"] < end,
              "this-activation")
    case.need(c["fd"] >= 3 and c["recv_calls"] == 1 and c["recv"] == REQUEST_BYTES, "request")
    case.need(c["send_calls"] == 1 and c["sent"] == REPLY_BYTES
              and c["request_eof"] <= c["sent_at"] <= c["shutdown_at"] <= end, "reply")
    case.need(c["client_tid"] > 1 and c["client_tid"] not in x["census"] and c["client_fd"] >= 3
              and c["received"] == c["sent"]
              and c["request_eof"] <= c["received_at"] <= c["eof_at"] <= end
              and c["sent_at"] <= c["eof_at"] and c["closed_at"] == 0
              and c["rechecks"] >= 2 and c["eof_at"] <= c["client_closed_at"] <= end, "completed")


def _boot_b(b, arxd_sha256):
    """Disagreement: a fresh daemon passed entry, exited 3 before READY, cleanly."""
    case = _Case("boot B disagreement")
    a = b["activation"]
    _settled(case, a)
    pre, f = a["pre"], a["final"]
    case.need(pre["active"] == "inactive" and pre["sub"] == "dead" and pre["result"] == "success"
              and pre["main_pid"] == pre["control_pid"] == pre["exec_main_exit"] == 0
              and pre["invocation"] == "" and pre["inactive_exit"] == 0 and pre["active_enter"] == 0
              and pre["n_restarts"] == 0 and pre["exec_main_pid"] == 0 and pre["exec_main_start"] == 0,
              "first-activation")
    case.need(f["invocation"] not in (pre["invocation"], "0"*32) and len(f["invocation"]) == 32, "invocation")
    case.need(f["active"] == "failed" and f["sub"] == "failed" and f["result"] == "exit-code"
              and f["main_pid"] == 0 and f["control_pid"] == 0, "final-state")
    case.need(f["exec_main_code"] == CLD_EXITED and f["exec_main_status"] == 3, "role1-exit")
    case.need(0 < f["inactive_exit"] and f["exec_main_pid"] > 1, "fresh-main")
    # Role 2 ran the activation-bound cleanup and exited 0.
    _fresh(case, f, _post(case, f, 0))
    case.need(_no_ready(case, a, pre, f), "pre-ready")
    case.need(a["job"] == "failed", "start-job")
    case.need(f["n_restarts"] == 0, "restart-prevented")
    case.need(not a["endpoint_after"] and a["activation_dirs_after"] == 0 and not a["published"]
              and a["runtime_entries"] == 0, "no-endpoint")
    case.need(not a["state_changed"], "store-unchanged")
    case.need(a["serving"] is None and a["restarted_serving"] is None, "not-inspected")
    # The entry passed: Role 1 opened this activation's receipt before its
    # config check, and Role 2's completed cleanup committed `done` for it.
    case.need(a["receipt_before"] is None and a["crash_receipt"] is None
              and a["receipt"] == done_receipt(b["boot_id"], f["invocation"], arxd_sha256), "receipt")
    _exchange_ok(b["exchange"], f, b["lookup"])


def evaluate(a, b, arxd_sha256):
    """Both boots or nothing. Return fixed verdict labels, else raise ProofError."""
    _need(type(arxd_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", arxd_sha256) is not None, "arxd digest")
    _need(a["phase"] == "A" and b["phase"] == "B", "boot phases")
    _need(a["nonce"] != b["nonce"] and a["boot_id"] != b["boot_id"], "boot distinct")
    for summary in (a, b):
        phase = summary["phase"]
        manager = summary["manager"]
        _need(manager["unit_object"] == UNIT_OBJECT, f"boot {phase} manager unit-object")
        _need(manager["baseline_environment"] == BASELINE, f"boot {phase} manager baseline-environment")
        _tracer_ok(summary["tracer"], phase)
        _nss_view(summary["nss"], phase)
        _manager_rights(manager)
    life = a["lifecycle"]
    _cold_start(life["cold_start"])
    _failed_start(life["failed_start"])
    _clean_stop(life["clean_stop"])
    _crash_restart(life["crash_restart"])
    _daemon_reload(life["daemon_reload"])
    for name, injected in ENVIRONMENT.items():
        (_filtered if name in FILTERED else _environment)(name, a["environment"][name], injected)
    chain = _chain(a)
    _continuity(chain)
    _distinct_invocations(chain)
    for label, name, activation in chain:
        if name in SERVING:
            _item3(activation["serving"], activation["running"]["main_pid"])
        else:
            _need(activation["serving"] is None, f"{label} inspected")
        if name == "crash_restart":
            _item3(activation["restarted_serving"], activation["restart"]["main_pid"])
        else:
            _need(activation["restarted_serving"] is None, f"{label} restart-inspected")
    _receipts(chain, a["boot_id"], arxd_sha256)
    _lookup_health(a["lookup"], min(life["cold_start"]["running"][k] for k in ("inactive_exit", "exec_main_start")), "A")
    for name, expected in DIRECT.items():
        _direct(name, a["direct"][name], expected)
    _boot_b(b, arxd_sha256)
    _lookup_health(b["lookup"], min(b["activation"]["final"][k] for k in ("inactive_exit", "exec_main_start")), "B")
    return {
        "lifecycle": {case: "pass" for case in CASES},
        "environment": {name: "filtered" if name in FILTERED else "refused" for name in ENVIRONMENT},
        "direct": {name: DIRECT[name] for name in DIRECT},
        "locale_baseline": "accepted",
        "item3": "serving-threads-filtered-and-bounded",
        "accounts": {"A": "agreed-ready", "B": "disagreed-exit3-after-exchange"},
    }
