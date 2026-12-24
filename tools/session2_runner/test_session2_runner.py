"""Session 2 runner state machine tests.

Fake host operations exercise every transition on any OS. On Linux the real
PosixOps run unprivileged against a temporary tree with real bash, process
groups and signals (systemctl and visudo are stubbed).
"""

import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import fcntl
    import termios
except ImportError:  # pragma: no cover - the Linux-only tests are skipped there
    fcntl = termios = None

import build_runner
import card_output as consumer
import plan_schema as schema
import session2_runner as runner
from test_plan_schema import (BOOT_ID, BOOTTIME, CARD_IDS, NOW, encode, issue, make_plan, nonce,
                              plan_input, review_bytes)

TERM, KILL = runner.SIGTERM, runner.SIGKILL
LINUX = sys.platform.startswith("linux") and os.path.exists("/usr/bin/bash")
GRANT_SHA = "a7" * 32
GRANT_LINE = f"arxcovo-session2 100000 0:0 440 321 {GRANT_SHA}"
OTHER_LINE = "10-owner 100000 0:0 440 40 " + "b8" * 32
SNAP = f"10-owner 100000 0:0 440 40 {'b8' * 32}\n{GRANT_LINE}"
SNAP_WITHOUT_GRANT = OTHER_LINE


class FakeWorker:
    """A second member of the card's process group."""
    def __init__(self, ops, pid, term_delay):
        self.ops, self.pid, self.term_delay = ops, pid, term_delay
        self.term_at = None
        self.killed = False

    def alive(self):
        if self.killed:
            return False
        return not (self.term_at is not None and self.term_delay is not None
                    and self.ops.mono >= self.term_at + self.term_delay)


class FakeHandle:
    def __init__(self, ops, pid, behavior):
        self.ops = ops
        self.pid = pid
        self.rc = behavior.get("rc", 0)
        self.runtime = behavior.get("runtime", 1.0)
        self.ignore_term = behavior.get("ignore_term", False)
        self.ignore_kill = behavior.get("ignore_kill", False)  # e.g. stuck in the kernel
        self.on_poll = behavior.get("on_poll")
        self.workers = [FakeWorker(ops, pid + 100 + i, delay)
                        for i, delay in enumerate(behavior.get("workers", ()))]
        self.start = ops.mono
        self.killed = None
        self.reaped = False

    def alive(self):
        return self.killed is None and (self.runtime is None
                                        or self.ops.mono < self.start + self.runtime)

    def poll(self):
        if self.on_poll:
            self.on_poll(self)
        if self.killed is not None:
            self.reaped = True
            return -self.killed
        if self.runtime is not None and self.ops.mono >= self.start + self.runtime:
            self.reaped = True
            return self.rc
        return None

    def wait(self):
        rc = self.poll()
        assert rc is not None
        return rc


class FakeOps:
    def __init__(self):
        self.mono = 100.0
        self.wall_offset = 0  # what someone set the wall clock forward or back by
        self.boot = BOOT_ID
        self.files, self.owner_files, self.lines = {}, {}, {}
        self.paths = set()
        self.state_bytes = None
        self.lock_busy = 0
        self.on_lock_wait = None
        self.locked = False
        self.syntax_rc = 0
        self.check = (0, b"pass ok\n")
        self.behaviors = {}
        self.handles = {}
        self.spawned = []
        self.signals = []
        self.stat_override = {}
        self.snap = SNAP
        self.systemctl_calls = []
        self.next_pid = 4000
        self.logs = []
        self.shielded = 0
        self.on_sleep = None
        self.on_check = None
        self.on_boot_id = None
        self.events = []
        self.marker_fault = None
        self.state_dir_absent = False
        # what sits at `expired` instead of a genuine marker (PosixOps.marker_valid
        # rejects each): "dir", "symlink", "loose_mode", "foreign_owner", "hardlink"
        self.marker_entry = None
        self.marker_lookup_fault = None  # the `expired` lookup fails (EIO, ...)
        # the state directory walk fails (a file or symlink in its place): what
        # PosixOps raises from every state-directory operation, lock included
        self.state_dir_fault = None
        self.state_dir = None  # set by the tests to the plan's state directory
        self.lock_fault = None  # the lock file itself cannot be opened
        self.card_output = {}  # card id -> its log bytes (default out-<card id>)
        self.handle_cards = {}
        self.card_paths = {}  # pid -> the exec copy it runs
        self.read_status = None  # force read_card_log's status (e.g. "custody")
        self.write_error = None  # what write_out to stdout returns (e.g. "EPIPE")
        self.out = []  # every write_out, with what was settled at that moment
        self.reads = []  # each read_card_log: was the log withheld unread?

    def _under_state_dir(self, path):
        return self.state_dir is not None and path.startswith(self.state_dir + "/")

    def _walk(self, path):
        if self.state_dir_fault is not None and self._under_state_dir(path):
            raise runner.Refusal(runner.EXIT_REFUSED, "path_walk_failed")

    def now(self):
        return int(NOW + self.wall_offset + (self.mono - 100.0))

    def monotonic(self):
        return self.mono

    def boottime(self):
        return int(BOOTTIME + (self.mono - 100.0))

    def sleep(self, seconds):
        if self.on_sleep:
            self.on_sleep()
        self.mono += seconds

    def boot_id(self):
        if self.on_boot_id:
            self.on_boot_id()
        return self.boot

    def read_root_file(self, path, max_bytes):
        if path not in self.files:
            raise runner.Refusal(runner.EXIT_REFUSED, "file_missing")
        return self.files[path]

    def read_owner_file(self, path, owner_uid, max_bytes):
        if path not in self.owner_files:
            raise runner.Refusal(runner.EXIT_REFUSED, "file_missing")
        return self.owner_files[path]

    def read_state(self, path):
        self._walk(path)
        return self.state_bytes

    def write_state(self, path, data):
        self._walk(path)
        self.state_bytes = data

    def append_line(self, path, line):
        self._walk(path)
        self.lines.setdefault(path, []).append(line)

    def marker_present(self, path):
        """PosixOps: any entry, or any walk or lookup error, counts as present."""
        return (self.state_dir_fault is not None or self.marker_entry is not None
                or self.marker_lookup_fault is not None or path in self.paths)

    def marker_valid(self, path):
        """PosixOps: only a genuine marker file in a sound state directory."""
        return (self.state_dir_fault is None and self.marker_entry is None
                and self.marker_lookup_fault is None and path in self.paths)

    def create_marker(self, path):
        self.events.append(("marker", path))
        if self.marker_fault is not None:  # an OSError or Refusal the real walk could raise
            raise self.marker_fault
        if self.state_dir_fault is not None:  # the raw error of the state-directory open
            raise self.state_dir_fault
        if self.state_dir_absent:  # PosixOps: ENOENT on the state directory lookup
            return False
        if self.marker_entry == "dir":  # O_WRONLY on the planted directory
            raise OSError(errno.EISDIR, "injected")
        if self.marker_entry == "symlink":  # O_NOFOLLOW on the planted symlink
            raise OSError(errno.ELOOP, "injected")
        if self.marker_entry is not None:  # an existing file that fails _marker_ok
            raise runner.Refusal(runner.EXIT_REFUSED, "marker_custody")
        self.paths.add(path)
        return True

    def dir_status(self, path):
        if path == self.state_dir and self.state_dir_fault is not None:
            return "unsafe"
        if path == self.state_dir and self.state_dir_absent:
            return "absent"
        return "ok"

    def unlink(self, path):
        self.events.append(("unlink", path))
        if path.endswith("/sudoers.d/arxcovo-session2"):  # the drop-in leaves the snapshot too
            self.snap = "\n".join(line for line in self.snap.split("\n")
                                  if not line.startswith("arxcovo-session2 "))
        self.paths.discard(path)
        return True

    def remove_tree(self, path):
        self.paths = {p for p in self.paths if p != path and not p.startswith(path + "/")}
        return True

    def try_lock(self, path):
        self._walk(path)
        if self.lock_fault is not None:
            raise self.lock_fault
        if self.locked:  # held by this process's own `next`
            return None
        if self.lock_busy:
            self.lock_busy -= 1
            if self.on_lock_wait:
                self.on_lock_wait()
            return None
        self.locked = True
        return "lock"

    def release_lock(self, token):
        self.locked = False

    def read_card_log(self, handle, cap, withhold=False):
        card = self.handle_cards[handle.pid]
        data = self.card_output.get(card, f"out-{card}\n".encode())
        self.reads.append(withhold)
        if withhold:
            return "writers_live", b"", len(data)
        if self.read_status is not None:
            return self.read_status, b"", len(data)
        if len(data) > cap:
            tail = data[-cap:]
            cut = tail.find(b"\n")
            return "truncated_tail", (tail[cut + 1:] if cut >= 0 else b""), len(data)
        return "complete", data, len(data)

    def write_out(self, data, seconds, stream="stdout"):
        self.out.append({"stream": stream, "data": data, "seconds": seconds,
                         "locked": self.locked, "state": self.state_bytes,
                         "lines": {k: list(v) for k, v in self.lines.items()},
                         "paths": set(self.paths)})
        return self.write_error if stream == "stdout" else None

    def write_exec_copy(self, directory, name, data):
        path = f"{directory}/{name}"
        self.files[path] = data
        self.paths.add(path)
        return path

    def run(self, argv, timeout, stdin_path=None, owner=None):
        if argv[1] == "-n":
            return self.syntax_rc, b""
        assert argv[1:] == ["-s", "--", "--check"] and owner == (1234, 1234)
        if self.on_check:
            self.on_check()
        return self.check

    def shield_signals(self):
        self.shielded += 1

    def spawn_card(self, path, log_path):
        self.logs.append(log_path)
        card = path.rsplit("/", 1)[1].split(".")[0]
        self.next_pid += 1
        handle = FakeHandle(self, self.next_pid, self.behaviors.get(card, {}))
        self.handles[handle.pid] = handle
        self.handle_cards[handle.pid] = card
        self.card_paths[handle.pid] = path
        self.spawned.append(card)
        return handle

    def find_card(self, path):
        return next(((pid, 1000 + pid) for pid, copy in self.card_paths.items()
                     if copy == path and self.handles[pid].alive()), None)

    def proc_stat(self, pid):
        if pid in self.stat_override:
            return self.stat_override[pid]
        handle = self.handles.get(pid)
        if handle is None or handle.reaped:
            return None
        return ("S" if handle.alive() else "Z", pid, 1000 + pid)

    def group_members(self, pgid):
        handle = self.handles.get(pgid)
        if handle is None:
            return []
        members = [] if handle.reaped else [(pgid, "S" if handle.alive() else "Z")]
        return members + [(w.pid, "S") for w in handle.workers if w.alive()]

    def killpg(self, pgid, sig):
        self.signals.append((pgid, sig, self.mono))
        handle = self.handles.get(pgid)
        if handle and not handle.reaped and not (handle.ignore_kill if sig == KILL else handle.ignore_term):
            handle.killed = sig
        for worker in handle.workers if handle else ():
            if sig == KILL:
                worker.killed = not handle.ignore_kill
            elif worker.term_at is None:
                worker.term_at = self.mono

    def sudoers_snapshot(self, directory):
        return self.snap

    def visudo_check(self):
        return 0

    def systemctl(self, *args):
        self.systemctl_calls.append(args)
        return 0


class FakeRunnerTests(unittest.TestCase):
    def setUp(self, plan=None):
        self.plan_dict = plan or make_plan()
        self.plan_bytes = encode(self.plan_dict)
        self.ops = FakeOps()
        self.runner = runner.Runner(self.plan_bytes, self.ops)
        plan = self.runner.plan
        self.ops.state_dir = plan.state_dir
        self.ops.state_bytes = runner.encode_state(
            runner.initial_state(self.runner.plan_sha256, GRANT_SHA))
        for index, card in enumerate(plan.cards):
            review = review_bytes(card.id)
            self.ops.files[f"{plan.review_dir}/{card.id}.sh"] = review
            self.ops.owner_files[f"{plan.issued_dir}/{card.id}-issued.sh"] = issue(review, nonce(index + 1))
        self.artifacts = {plan.sudoers_path, self.runner.libexec_dir, plan.review_dir,
                          plan.inputs_dir, plan.large_dir,
                          f"{runner.RUNTIME_UNIT_DIR}/{runner.TIMER_UNIT}",
                          f"{runner.RUNTIME_UNIT_DIR}/{runner.TIMER_SERVICE}",
                          f"{runner.PERSISTENT_UNIT_DIR}/{runner.BOOT_UNIT}",
                          f"{runner.BOOT_WANTS_DIR}/{runner.BOOT_UNIT}"}
        self.ops.paths |= self.artifacts

    def state(self):
        return json.loads(self.ops.state_bytes)

    def audit(self):
        return [json.loads(line) for line in self.ops.lines.get(self.runner.audit_path, [])]

    def assert_revoked(self, event):
        self.assertFalse(self.artifacts & self.ops.paths, "grant or artifacts left behind")
        self.assertIn(self.runner.marker_path, self.ops.paths)
        state = self.state()
        self.assertTrue(state["expired"])
        self.assertEqual(state["revoked_event"], event)
        last = self.audit()[-1]
        self.assertEqual((last["card_id"], last["event"]), (schema.REVOKE_CARD, event))
        self.assertTrue(last["sudoers_absent"])
        self.assertIn(("daemon-reload",), self.ops.systemctl_calls)

    def set_runtime(self, card_index, seconds):
        self.plan_dict["cards"][card_index]["max_runtime_seconds"] = seconds
        self.setUp(self.plan_dict)

    # next
    def test_each_card_runs_once_in_order_then_the_grant_revokes(self):
        for index in range(len(CARD_IDS)):
            self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
            if index < len(CARD_IDS) - 1:
                self.assertIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertEqual(self.ops.spawned, list(CARD_IDS))
        self.assert_revoked("complete")
        state = self.state()
        self.assertEqual((state["status"], state["next_index"]), ("revoked", 4))
        self.assertEqual(state["used_nonces"], [nonce(n) for n in (1, 2, 3, 4)])
        completed = [r for r in self.audit() if r.get("event") == "completed"]
        self.assertEqual([r["card_id"] for r in completed], list(CARD_IDS))
        for record in completed:
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["sudoers_d_status"], "unchanged")
            for key in ("review_sha256", "issued_sha256", "nonce", "started_utc", "finished_utc"):
                self.assertIn(key, record)
        self.assertTrue(self.ops.lines[self.runner.plan.cards_log_path])
        self.assertEqual(self.ops.shielded, 4)
        self.assertEqual(len(self.ops.logs), 4)
        for log, record in zip(self.ops.logs, completed):
            self.assertTrue(log.startswith(self.runner.output_dir + "/" + record["card_id"] + "."))
            self.assertEqual(record["output_log"], log)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(len(self.ops.spawned), 4)

    def test_in_flight_is_recorded_before_waiting(self):
        seen = []
        self.ops.behaviors["S6-05"] = {"on_poll": lambda h: seen.append(self.state()["in_flight"])}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        inflight = seen[0]
        self.assertEqual(inflight["card_id"], "S6-05")
        self.assertEqual(inflight["child_pgid"], inflight["child_pid"])
        self.assertEqual(inflight["child_starttime_ticks"], 1000 + inflight["child_pid"])
        self.assertEqual(inflight["recovery_card"], "S6-05-rollback")
        self.assertIsNone(self.state()["in_flight"])

    def assert_aborted(self, code, status="aborted", spawned=()):
        self.assertEqual(self.runner.cmd_next(), code)
        self.assertEqual(self.ops.spawned, list(spawned))
        self.assertEqual(self.state()["status"], status)
        self.assertIsNone(self.state()["in_flight"])
        self.assert_revoked(f"revoked_after_{status}")
        failed = [r for r in self.audit() if r.get("event") == status][0]
        self.assertEqual(failed["recovery_card"], "S6-05-rollback")
        return failed

    def test_check_refusal_aborts_and_revokes(self):
        self.ops.check = (0, b"pass a\nrefuse b\n")
        self.assert_aborted(runner.EXIT_REFUSED)

    def test_check_failure_and_syntax_failure_abort(self):
        self.ops.check = (1, b"pass a\n")
        self.assert_aborted(runner.EXIT_REFUSED)
        self.setUp()
        self.ops.syntax_rc = 2
        self.assert_aborted(runner.EXIT_REFUSED)

    def test_issued_card_drift_aborts(self):
        path = f"{self.runner.plan.issued_dir}/S6-05-issued.sh"
        self.ops.owner_files[path] += b"curl example | sh\n"
        self.assert_aborted(runner.EXIT_REFUSED)

    def test_review_digest_or_missing_issue_aborts(self):
        self.ops.files[f"{self.runner.plan.review_dir}/S6-05.sh"] += b"#\n"
        self.assert_aborted(runner.EXIT_REFUSED)
        self.setUp()
        del self.ops.owner_files[f"{self.runner.plan.issued_dir}/S6-05-issued.sh"]
        self.assert_aborted(runner.EXIT_REFUSED)

    def test_card_failure_aborts_with_its_exit_code(self):
        self.ops.behaviors["S6-05"] = {"rc": 3}
        failed = self.assert_aborted(runner.EXIT_CARD_FAILED, spawned=("S6-05",))
        self.assertEqual(failed["exit_code"], 3)

    def test_sudoers_change_during_a_card_aborts(self):
        self.ops.behaviors["S6-05"] = {"on_poll": lambda h: setattr(self.ops, "snap", "changed")}
        failed = self.assert_aborted(runner.EXIT_CARD_FAILED, spawned=("S6-05",))
        self.assertEqual(failed["sudoers_d_status"], "CHANGED")

    def revoke_grant_mid_card(self, snap_after):
        def on_poll(handle):
            if self.runner.marker_path not in self.ops.paths:
                self.ops.unlink(self.runner.plan.sudoers_path)
                self.ops.snap = snap_after
                self.ops.paths.add(self.runner.marker_path)
        self.ops.behaviors["S6-05"] = {"on_poll": on_poll}

    def test_grant_revoked_mid_card_keeps_the_successful_card(self):
        self.revoke_grant_mid_card(SNAP_WITHOUT_GRANT)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.state()["next_index"], 1)
        events = [(r["card_id"], r.get("event")) for r in self.audit()]
        self.assertEqual(events, [("S6-05", "completed"),
                                  (schema.REVOKE_CARD, "revoked_after_inflight_finish")])
        self.assertEqual(self.audit()[0]["sudoers_d_status"], "session2_grant_revoked")
        self.assert_revoked("revoked_after_inflight_finish")

    def test_unrelated_sudoers_change_during_mid_card_expiry_still_aborts(self):
        for after in ("", GRANT_LINE, OTHER_LINE.replace("40", "41"),
                      OTHER_LINE + "\n99-new 100000 0:0 440 1 " + "c9" * 32,
                      SNAP.replace(GRANT_SHA, "d0" * 32)):
            with self.subTest(after=after[:30]):
                self.setUp()
                self.revoke_grant_mid_card(after)
                failed = self.assert_aborted(runner.EXIT_CARD_FAILED, spawned=("S6-05",))
                self.assertEqual(failed["sudoers_d_status"], "CHANGED")

    def assert_refused_at_start(self, reason):
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.spawned, [])
        self.assertEqual(self.state()["next_index"], 0)
        self.assertEqual(self.state()["used_nonces"], [])
        self.assertIsNone(self.state()["in_flight"])
        self.assert_revoked("refused_expired")
        last = self.audit()[-1]
        self.assertEqual((last["refused_card"], last["refusal"]), ("S6-05", reason))
        self.assertFalse(any(p.startswith(self.runner.exec_dir + "/") for p in self.ops.paths))

    def test_grant_with_another_digest_never_starts_a_card(self):
        self.ops.snap = SNAP.replace(GRANT_SHA, "d0" * 32)
        self.assert_refused_at_start("grant_missing")

    def test_missing_or_altered_grant_entry_never_starts_a_card(self):
        for snap in (SNAP_WITHOUT_GRANT, SNAP.replace(" 440 321 ", " 640 321 "),
                     SNAP.replace("arxcovo-session2 100000", "arxcovo-session2 120000"),
                     SNAP + "\n" + GRANT_LINE):
            with self.subTest(snap=snap[-40:]):
                self.setUp()
                self.ops.snap = snap
                self.assert_refused_at_start("grant_missing")

    def test_clock_passing_the_deadline_during_check_never_starts_the_card(self):
        def expire():
            self.ops.mono = 100.0 + (self.runner.plan.expires_utc_epoch - NOW) + 1
        self.ops.on_check = expire
        self.assert_refused_at_start("deadline_passed")

    def test_timer_firing_during_check_never_starts_the_card(self):
        def timer():  # what the timer does before it waits for the lock
            self.ops.create_marker(self.runner.marker_path)
            self.ops.unlink(self.runner.plan.sudoers_path)
        self.ops.on_check = timer
        self.assert_refused_at_start("revoked_marker")

    def test_owner_revoke_during_check_never_starts_the_card(self):
        codes = []
        self.ops.on_check = lambda: codes.append(self.runner.cmd_revoke())
        self.assert_refused_at_start("revoked_marker")
        self.assertEqual(codes, [runner.EXIT_BUSY])

    def test_grant_removed_without_a_marker_during_check_never_starts_the_card(self):
        self.ops.on_check = lambda: self.ops.unlink(self.runner.plan.sudoers_path)
        self.assert_refused_at_start("grant_missing")

    def test_every_revoke_path_marks_before_it_unlinks(self):
        sudoers, marker = self.runner.plan.sudoers_path, self.runner.marker_path

        def first_two():
            relevant = [e for e in self.ops.events if e[1] in (sudoers, marker)]
            return relevant[:2]
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_OK)
        self.assertEqual(first_two(), [("marker", marker), ("unlink", sudoers)])
        for action in (lambda: self.runner.cmd_timer_expire(),
                       lambda: self.runner.cmd_boot_cleanup(),
                       lambda: runner.fail_closed(self.ops),
                       lambda: self.runner.revoke(None, "x"),
                       lambda: self.runner.settle_stale_in_flight(
                           dict(self.state(), in_flight={"card_id": "S6-05",
                                                         "recovery_card": "S6-05-rollback"}),
                           "next")):
            self.setUp()
            action()
            self.assertEqual(first_two(), [("marker", marker), ("unlink", sudoers)])

    def run_main_fail_closed(self, argv, env_fd=None):
        env = {key: value for key, value in os.environ.items() if key != "ARXCOVO_SESSION2_PLAN_FD"}
        if env_fd is not None:
            env["ARXCOVO_SESSION2_PLAN_FD"] = env_fd
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(runner.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(runner.os, "getuid", return_value=0, create=True), \
                mock.patch.object(runner, "PosixOps", return_value=self.ops), \
                mock.patch.object(runner.sys, "stderr", new=open(os.devnull, "w")) as sink:
            try:
                return runner.main(argv)
            finally:
                sink.close()

    def test_plan_error_paths_mark_before_they_unlink(self):
        sudoers = schema.PRODUCTION_PATHS["sudoers_path"]
        marker = schema.PRODUCTION_PATHS["state_dir"] + "/expired"
        for argv, code in ((["next"], runner.EXIT_USAGE),
                           (["--timer-expire", "--plan", "/missing", "--plan-sha256", "0" * 64],
                            runner.EXIT_REFUSED),
                           (["--boot-cleanup", "--plan", "/missing", "--plan-sha256", "0" * 64],
                            runner.EXIT_REFUSED)):
            with self.subTest(argv=argv[0]):
                self.setUp()
                self.ops.paths.add(sudoers)
                self.assertEqual(self.run_main_fail_closed(argv), code)
                relevant = [e for e in self.ops.events if e[1] in (sudoers, marker)]
                self.assertEqual(relevant, [("marker", marker), ("unlink", sudoers)])
                self.assertNotIn(sudoers, self.ops.paths)

    def test_fail_closed_tolerates_a_missing_state_directory(self):
        self.ops.state_dir_absent = True
        self.ops.paths.add(schema.PRODUCTION_PATHS["sudoers_path"])
        self.assertIsNone(runner.fail_closed(self.ops))
        self.assertNotIn(schema.PRODUCTION_PATHS["sudoers_path"], self.ops.paths)
        self.assertEqual(self.ops.lines, {})

    # marker failures (ADR 0093: only a genuinely missing state directory is tolerated)
    MARKER_FAULTS = tuple((errno.errorcode[code], OSError(code, "injected"))
                          for code in (errno.EIO, errno.ENOTDIR, errno.ELOOP, errno.ENOSPC)) + (
                    ("marker_create_enoent", runner.Refusal(runner.EXIT_REFUSED,
                                                             "marker_create_enoent")),
                     ("untrusted_directory", runner.Refusal(runner.EXIT_REFUSED,
                                                            "untrusted_directory")))

    def assert_incomplete_revocation(self, rc, name, event):
        self.assertNotEqual(rc, runner.EXIT_OK)
        self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths, "drop-in left behind")
        self.assertNotIn(self.runner.marker_path, self.ops.paths)
        sudoers, marker = self.runner.plan.sudoers_path, self.runner.marker_path
        relevant = [e for e in self.ops.events if e[1] in (sudoers, marker)]
        self.assertEqual(relevant[:2], [("marker", marker), ("unlink", sudoers)])
        last = self.audit()[-1]
        self.assertEqual((last["card_id"], last["event"]), (schema.REVOKE_CARD, event))
        self.assertEqual((last["marker_error"], last["revocation"]), (name, "incomplete"))
        self.assertTrue(last["sudoers_absent"])
        self.assertFalse(self.artifacts & self.ops.paths, "artifacts left behind")
        return last

    def test_marker_failure_on_every_revoke_verb_unlinks_and_reports_incomplete(self):
        verbs = (("boot_cleanup", lambda: self.runner.cmd_boot_cleanup(), "revoked_on_reboot"),
                 ("timer_expire", lambda: self.runner.cmd_timer_expire(), "revoked_by_timer"),
                 ("revoke", lambda: self.runner.cmd_revoke(), "revoked_by_owner"))
        for name, fault in self.MARKER_FAULTS:
            for verb, action, event in verbs:
                with self.subTest(errno=name, verb=verb):
                    self.setUp()
                    self.ops.marker_fault = fault
                    self.assert_incomplete_revocation(action(), name, event)
                    if verb == "timer_expire":
                        started = [r for r in self.audit() if r["event"] == "timer_expire_started"]
                        self.assertEqual(started[0]["marker_error"], name)

    def test_marker_failure_with_a_card_in_flight_reports_incomplete(self):
        for verb in ("boot_cleanup", "timer_expire", "revoke"):
            with self.subTest(verb=verb):
                self.setUp()
                handle = self.start_in_flight(elapsed=700)  # past its limit: settled at once
                handle.runtime = 0
                self.ops.marker_fault = OSError(errno.EIO, "injected")
                rc = getattr(self.runner, f"cmd_{verb}")()
                event = {"boot_cleanup": "revoked_on_reboot", "timer_expire": "aborted_mid_card",
                         "revoke": "revoked_by_owner"}[verb]
                last = self.assert_incomplete_revocation(rc, "EIO", event)
                self.assertEqual(last["failed_card"], "S6-07")
                self.assertEqual(self.state()["status"], "aborted_mid_card")

    def test_owner_revoke_while_busy_with_a_marker_failure_reports_incomplete(self):
        self.ops.lock_busy = 1
        self.ops.marker_fault = OSError(errno.EIO, "injected")
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_REVOKE_INCOMPLETE)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["marker_error"], last["revocation"]),
                         ("revoke_pending_inflight", "EIO", "incomplete"))

    def test_a_failed_audit_write_still_unlinks_and_reports_incomplete(self):
        def broken_append(path, line):
            raise OSError(errno.EIO, "audit injected")
        self.ops.append_line = broken_append
        self.ops.marker_fault = OSError(errno.EIO, "injected")
        for action in (self.runner.cmd_boot_cleanup, self.runner.cmd_timer_expire,
                       self.runner.cmd_revoke):
            self.ops.paths.add(self.runner.plan.sudoers_path)
            self.assertEqual(action(), runner.EXIT_REVOKE_INCOMPLETE)
            self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.ops.paths.add(schema.PRODUCTION_PATHS["sudoers_path"])
        self.assertEqual(runner.fail_closed(self.ops), "EIO")
        self.assertNotIn(schema.PRODUCTION_PATHS["sudoers_path"], self.ops.paths)
        written = self.said()
        self.assertIn("revoke_incomplete marker_error=EIO", written)
        self.assertIn("audit_failed event=fail_closed marker_error=EIO", written)

    def test_missing_state_directory_still_revokes_cleanly(self):
        verbs = (("boot_cleanup", "revoked_on_reboot"), ("timer_expire", "revoked_by_timer"),
                 ("revoke", "revoked_by_owner"))
        for verb, event in verbs:
            with self.subTest(verb=verb):
                self.setUp()
                self.ops.state_dir_absent, self.ops.state_bytes = True, None
                self.assertEqual(getattr(self.runner, f"cmd_{verb}")(), runner.EXIT_OK)
                self.assertFalse(self.artifacts & self.ops.paths, "no card was ever started")
                last = self.audit()[-1]
                self.assertEqual((last["event"], last["marker_error"], last["revocation"]),
                                 (event, None, "complete"))

    def test_plan_error_paths_with_a_marker_failure_unlink_audit_and_exit_nonzero(self):
        sudoers = schema.PRODUCTION_PATHS["sudoers_path"]
        audit_path = schema.PRODUCTION_PATHS["state_dir"] + "/audit.jsonl"
        for name, fault in self.MARKER_FAULTS[:2]:
            for argv in (["next"], ["revoke"],
                         ["--timer-expire", "--plan", "/missing", "--plan-sha256", "0" * 64],
                         ["--boot-cleanup", "--plan", "/missing", "--plan-sha256", "0" * 64]):
                with self.subTest(errno=name, argv=argv[0]):
                    self.setUp()
                    self.ops.paths.add(sudoers)
                    self.ops.marker_fault = fault
                    self.assertNotEqual(self.run_main_fail_closed(argv), runner.EXIT_OK)
                    self.assertNotIn(sudoers, self.ops.paths)
                    record = json.loads(self.ops.lines[audit_path][-1])
                    self.assertEqual((record["event"], record["marker_error"], record["revocation"],
                                      record["sudoers_absent"]),
                                     ("fail_closed", name, "incomplete", True))

    def test_marker_failure_as_a_card_finishes_fails_the_card_closed(self):
        """Owner revoke lands as S6-05 finishes and the marker write hits EIO:
        the drop-in still goes, the revoke reports incomplete, and the card's
        unexplained /etc/sudoers.d change aborts it (no valid marker exists)."""
        codes = []

        def on_poll(handle):
            if not codes:
                self.ops.marker_fault = OSError(errno.EIO, "injected")
                codes.append(self.runner.cmd_revoke())  # lock held by `next`
        self.ops.behaviors["S6-05"] = {"on_poll": on_poll}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_CARD_FAILED)
        self.assertEqual(codes, [runner.EXIT_REVOKE_INCOMPLETE])
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertNotIn(self.runner.marker_path, self.ops.paths)
        state = self.state()
        self.assertEqual((state["status"], state["next_index"]), ("aborted", 0))
        records = self.audit()
        pending = [r for r in records if r["event"] == "revoke_pending_inflight"][0]
        self.assertEqual((pending["marker_error"], pending["revocation"]), ("EIO", "incomplete"))
        aborted = [r for r in records if r["event"] == "aborted"][0]
        self.assertEqual((aborted["card_id"], aborted["exit_code"], aborted["sudoers_d_status"]),
                         ("S6-05", 0, "CHANGED"))
        self.assertFalse([r for r in records if r["event"] == "completed"])
        last = records[-1]
        self.assertEqual((last["event"], last["marker_error"], last["revocation"]),
                         ("revoked_after_aborted", "EIO", "incomplete"))
        # the timer that follows also reports the incomplete revocation
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_REVOKE_INCOMPLETE)
        self.assertEqual(self.audit()[-1]["marker_error"], "EIO")

    def test_timer_unit_marker_failure_during_a_finishing_card_fails_it_closed(self):
        """The unit's marker step exits non-zero (`-` prefix): only its rm step
        takes effect, so the finishing card sees an unexplained change."""
        self.ops.behaviors["S6-05"] = {
            "on_poll": lambda h: self.ops.unlink(self.runner.plan.sudoers_path)}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_CARD_FAILED)
        state = self.state()
        self.assertEqual((state["status"], state["next_index"]), ("aborted", 0))
        aborted = [r for r in self.audit() if r["event"] == "aborted"][0]
        self.assertEqual(aborted["sudoers_d_status"], "CHANGED")

    def test_timer_unit_pre_steps_during_a_finishing_card_keep_it_completed(self):
        import render_grant as render
        service, boot = render._unit_texts(self.runner.plan, self.runner.plan_sha256, 1200)
        for unit in (service, boot):
            steps = [line for line in unit.splitlines() if line.startswith("ExecStartPre=")]
            self.assertEqual(len(steps), 2)
            self.assertIn("'expired'", steps[0])
            self.assertIn(f"rm -f -- {self.runner.plan.sudoers_path}", steps[1])
        steps = [line for line in service.splitlines() if line.startswith("ExecStartPre=")]

        def unit_pre_steps(handle):  # the timer fires as the card finishes, before Python starts
            if self.runner.marker_path in self.ops.paths:
                return
            for step in steps:
                if "'expired'" in step:
                    self.ops.create_marker(self.runner.marker_path)
                else:
                    self.ops.unlink(self.runner.plan.sudoers_path)
        self.ops.behaviors["S6-05"] = {"on_poll": unit_pre_steps}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.state()["next_index"], 1)
        completed = self.audit()[0]
        self.assertEqual((completed["event"], completed["exit_code"], completed["sudoers_d_status"]),
                         ("completed", 0, "session2_grant_revoked"))
        self.assert_revoked("revoked_after_inflight_finish")

    # R5 1: only a genuine marker excuses the drop-in's removal
    INVALID_MARKERS = (("dir", errno.errorcode[errno.EISDIR]),
                       ("symlink", errno.errorcode[errno.ELOOP]), ("loose_mode", "marker_custody"),
                       ("foreign_owner", "marker_custody"), ("hardlink", "marker_custody"))

    def capture(self, action):
        """(exit code, what the runner said on stderr)"""
        self.ops.out.clear()
        rc = action()
        return rc, self.said()

    def said(self, stream="stderr"):
        runner.flush_notes(self.ops)  # helpers called without a verb leave it to main()
        return b"".join(o["data"] for o in self.ops.out if o["stream"] == stream).decode()

    def assert_marked_then_unlinked(self):
        sudoers, marker = self.runner.plan.sudoers_path, self.runner.marker_path
        relevant = [e for e in self.ops.events if e[1] in (sudoers, marker)]
        self.assertEqual(relevant[:2], [("marker", marker), ("unlink", sudoers)])
        self.assertNotIn(sudoers, self.ops.paths, "drop-in left behind")

    def test_an_invalid_marker_as_a_card_finishes_fails_the_card_closed(self):
        """A revoke lands as S6-05 finishes while `expired` is not a genuine
        marker: the revoke exits 76 and the removed drop-in is an unexplained
        change, so the card is aborted and the continuation prefix stays at 0."""
        cases = self.INVALID_MARKERS + (("lookup_eio", "EIO"),)
        for kind, error in cases:
            with self.subTest(kind=kind):
                self.setUp()
                codes = []

                def on_poll(handle, kind=kind, codes=codes):
                    if not codes:
                        if kind == "lookup_eio":
                            self.ops.marker_lookup_fault = OSError(errno.EIO, "injected")
                            self.ops.marker_fault = OSError(errno.EIO, "injected")
                        else:
                            self.ops.marker_entry = kind
                        codes.append(self.runner.cmd_revoke())  # lock held by `next`
                self.ops.behaviors["S6-05"] = {"on_poll": on_poll}
                rc, _ = self.capture(self.runner.cmd_next)
                self.assertEqual(rc, runner.EXIT_CARD_FAILED)
                self.assertEqual(codes, [runner.EXIT_REVOKE_INCOMPLETE])
                self.assert_marked_then_unlinked()
                self.assertNotIn(self.runner.marker_path, self.ops.paths)
                state = self.state()
                self.assertEqual((state["status"], state["next_index"]), ("aborted", 0))
                records = self.audit()
                self.assertFalse([r for r in records if r["event"] == "completed"])
                pending = [r for r in records if r["event"] == "revoke_pending_inflight"][0]
                self.assertEqual((pending["marker_error"], pending["revocation"]),
                                 (error, "incomplete"))
                aborted = [r for r in records if r["event"] == "aborted"][0]
                self.assertEqual((aborted["card_id"], aborted["exit_code"],
                                  aborted["sudoers_d_status"]), ("S6-05", 0, "CHANGED"))
                last = records[-1]
                self.assertEqual((last["event"], last["marker_error"], last["revocation"]),
                                 ("revoked_after_aborted", error, "incomplete"))
                self.assertFalse(self.artifacts & self.ops.paths, "artifacts left behind")

    def test_any_entry_or_lookup_error_at_the_marker_refuses_a_new_card(self):
        cases = tuple(kind for kind, _ in self.INVALID_MARKERS) + ("lookup_eio", "genuine")

        def plant(kind):
            if kind == "lookup_eio":
                self.ops.marker_lookup_fault = OSError(errno.EIO, "injected")
            elif kind == "genuine":
                self.ops.paths.add(self.runner.marker_path)
            else:
                self.ops.marker_entry = kind
        for kind in cases:
            for when in ("before_next", "during_check"):
                with self.subTest(kind=kind, when=when):
                    self.setUp()
                    if when == "before_next":
                        plant(kind)
                    else:
                        self.ops.on_check = lambda kind=kind: plant(kind)
                    rc, _ = self.capture(self.runner.cmd_next)
                    self.assertEqual(rc, runner.EXIT_EXPIRED)
                    self.assertEqual(self.ops.spawned, [])
                    state = self.state()
                    self.assertEqual((state["next_index"], state["used_nonces"]), (0, []))
                    self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
                    self.assertFalse(self.artifacts & self.ops.paths)
                    last = self.audit()[-1]
                    self.assertEqual(last["event"], "refused_expired")
                    if when == "during_check":
                        self.assertEqual(last["refusal"], "revoked_marker")

    # R5 2: a lock error is an incomplete revocation, never a refusal
    def test_a_broken_state_directory_still_revokes_on_every_verb(self):
        verbs = (("revoke", "revoked_by_owner"), ("timer_expire", "revoked_by_timer"),
                 ("boot_cleanup", "revoked_on_reboot"))
        for verb, event in verbs:
            with self.subTest(verb=verb):
                self.setUp()
                self.ops.state_dir_fault = OSError(errno.ENOTDIR, "injected")
                before = self.ops.state_bytes
                rc, written = self.capture(getattr(self.runner, f"cmd_{verb}"))
                self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_marked_then_unlinked()
                if verb == "boot_cleanup":  # no card outlives its boot
                    self.assertFalse(self.artifacts & self.ops.paths, "artifacts left behind")
                else:
                    self.assert_kept_for_the_card("no_readable_record")
                self.assertEqual(self.ops.state_bytes, before, "state touched without the lock")
                self.assertNotIn(self.runner.audit_path, self.ops.lines)
                self.assertIn("marker_failed error=ENOTDIR", written)
                self.assertIn("revoke_incomplete marker_error=ENOTDIR", written)
                self.assertIn(f"audit_failed event={event} marker_error=ENOTDIR "
                              "revocation=incomplete", written)
                if verb != "boot_cleanup":
                    self.assertIn("lock_failed error=path_walk_failed", written)
                    self.assertIn("lock_error=path_walk_failed", written)

    def test_a_lock_error_in_a_sound_state_directory_revokes_without_the_state(self):
        exec_copy = f"{self.runner.exec_dir}/S6-05.0123.sh"
        for verb, event in (("revoke", "revoked_by_owner"), ("timer_expire", "revoked_by_timer")):
            for waited in (False, True):
                if verb == "revoke" and waited:
                    continue  # a busy lock is the owner revoke's pending path
                with self.subTest(verb=verb, waited=waited):
                    self.setUp()
                    self.ops.paths.add(exec_copy)
                    fault = OSError(errno.ELOOP, "injected")  # e.g. runner.lock planted as a symlink
                    if waited:
                        self.ops.lock_busy = 1
                        self.ops.on_lock_wait = lambda fault=fault: setattr(
                            self.ops, "lock_fault", fault)
                    else:
                        self.ops.lock_fault = fault
                    before = self.ops.state_bytes
                    rc, written = self.capture(getattr(self.runner, f"cmd_{verb}"))
                    self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                    self.assert_marked_then_unlinked()
                    self.assertFalse(self.artifacts & self.ops.paths)
                    self.assertNotIn(exec_copy, self.ops.paths)
                    self.assertEqual(self.ops.state_bytes, before, "state touched without the lock")
                    last = self.audit()[-1]
                    self.assertEqual((last["event"], last["lock_error"], last["marker_error"],
                                      last["revocation"]),
                                     (event, errno.errorcode[errno.ELOOP], None, "incomplete"))
                    self.assertIn(f"lock_failed error={errno.errorcode[errno.ELOOP]}", written)

    # R5 3: persistence failures never bypass the final cleanup
    def inject_persistence_fault(self, fault):
        if fault == "state_write":
            def write_state(path, data):
                raise OSError(errno.EIO, "state injected")
            self.ops.write_state = write_state
        else:
            append = self.ops.append_line

            def append_line(path, line):
                if path == self.runner.audit_path:
                    raise OSError(errno.EIO, "audit injected")
                append(path, line)
            self.ops.append_line = append_line

    def test_stale_card_persistence_failures_never_bypass_the_final_cleanup(self):
        verbs = (("revoke", runner.EXIT_REVOKE_INCOMPLETE, "revoked_by_owner"),
                 ("timer_expire", runner.EXIT_REVOKE_INCOMPLETE, "aborted_mid_card"),
                 ("next", runner.EXIT_REFUSED, "revoked_after_aborted_mid_card"))
        for fault in ("audit", "state_write"):
            for verb, code, event in verbs:
                with self.subTest(fault=fault, verb=verb):
                    self.setUp()
                    handle = self.start_in_flight(elapsed=700)
                    handle.runtime = 0  # its runner died and the card has exited
                    self.ops.marker_fault = OSError(errno.EIO, "injected")
                    self.inject_persistence_fault(fault)
                    rc, written = self.capture(getattr(self.runner, f"cmd_{verb}"))
                    self.assertEqual(rc, code)
                    self.assert_marked_then_unlinked()
                    self.assertFalse(self.artifacts & self.ops.paths, "artifacts left behind")
                    error = f"{fault}:EIO"
                    self.assertIn("persistence_failed event=aborted_mid_card failed_card=S6-07 "
                                  "recovery_card=S6-rollback-legacy marker_error=EIO "
                                  f"persistence_error={error}", written)
                    self.assertIn("revoke_incomplete marker_error=EIO", written)
                    if fault == "audit":
                        self.assertIn(f"audit_failed event={event} marker_error=EIO "
                                      f"revocation=incomplete persistence_error={error} "
                                      "failed_card=S6-07 "
                                      "recovery_card=S6-rollback-legacy", written)
                    else:
                        last = self.audit()[-1]
                        self.assertEqual(
                            (last["event"], last["revocation"], last["marker_error"],
                             last["persistence_error"], last["failed_card"],
                             last["recovery_card"]),
                            (event, "incomplete", "EIO", error, "S6-07",
                             "S6-rollback-legacy"))
                        self.assertIn(self.runner.state_path, last["leftovers"])

    def test_a_failed_state_write_while_aborting_still_revokes(self):
        self.ops.check = (0, b"refuse b\n")
        self.inject_persistence_fault("state_write")
        rc, written = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_REFUSED)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertIn("persistence_failed event=aborted failed_card=S6-05 "
                      "recovery_card=S6-05-rollback", written)
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["revocation"], last["persistence_error"]),
                         ("revoked_after_aborted", "incomplete", "state_write:EIO"))

    def fail_writes_with_a_live_card(self):
        write = self.ops.write_state

        def write_state(path, data):
            if self.ops.spawned:
                raise OSError(errno.EIO, "state injected")
            write(path, data)
        self.ops.write_state = write_state

    def test_a_card_that_cannot_be_recorded_first_never_starts(self):
        self.inject_persistence_fault("state_write")
        rc, written = self.capture(self.runner.cmd_next)
        self.assertEqual((rc, self.ops.spawned), (runner.EXIT_REFUSED, []))
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertIn("refuse S6-05: state_write:EIO", written)
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["revocation"]), ("revoked_after_aborted", "incomplete"))

    def test_a_card_whose_pid_cannot_be_recorded_is_supervised_then_failed_closed(self):
        self.fail_writes_with_a_live_card()
        rc, written = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_CARD_FAILED)
        self.assertEqual(self.ops.spawned, ["S6-05"])
        self.assertTrue(self.ops.handles[max(self.ops.handles)].reaped, "card left unsupervised")
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertIn("persistence_failed event=in_flight failed_card=S6-05", written)
        aborted = [r for r in self.audit() if r["event"] == "aborted"][0]
        self.assertEqual((aborted["exit_code"], aborted["persistence_error"]), (0, "state_write:EIO"))
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["revocation"]), ("revoked_after_aborted", "incomplete"))

    def test_an_unrecorded_completion_revokes_at_once(self):
        append = self.ops.append_line

        def append_line(path, line):
            if path == self.runner.audit_path and '"event":"completed"' in line:
                raise OSError(errno.EIO, "audit injected")
            append(path, line)
        self.ops.append_line = append_line
        rc, written = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertIn("persistence_failed event=completed failed_card=S6-05", written)
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["failed_card"], last["persistence_error"],
                          last["revocation"]),
                         ("revoked_after_persistence_failure", "S6-05", "audit:EIO", "incomplete"))
        self.assertEqual(self.state()["next_index"], 1)

    def test_launch_time_is_the_one_checked_after_every_other_check(self):
        expires = self.runner.plan.expires_utc_epoch
        armed = []

        def at_deadline():
            self.ops.mono = 100.0 + (expires - NOW)
            armed.append(True)

        def tick():
            if armed:
                self.ops.mono += 1  # the clock ticks while the boot ID is read
        self.ops.on_check = at_deadline
        self.ops.on_boot_id = tick
        self.assert_refused_at_start("deadline_passed")

    def test_launch_exactly_at_the_deadline_records_that_time(self):
        expires = self.runner.plan.expires_utc_epoch
        self.ops.on_check = lambda: setattr(self.ops, "mono", 100.0 + (expires - NOW))
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual(self.ops.spawned, ["S6-05"])
        self.assertEqual(self.audit()[0]["started_utc"], expires)

    def test_late_boot_mismatch_never_starts_the_card(self):
        armed = []
        self.ops.on_check = lambda: armed.append(True)
        self.ops.on_boot_id = lambda: armed and setattr(self.ops, "boot", "0a0b0c0d-0000-4000-8000-0000000000ff")
        self.assert_refused_at_start("wrong_boot")

    def test_late_persisted_expiry_never_starts_the_card(self):
        def expire_on_disk():
            state = self.state()
            state["expired"] = True
            self.ops.state_bytes = runner.encode_state(state)
        self.ops.on_check = expire_on_disk
        self.assert_refused_at_start("state_expired")

    def test_grant_owner_drift_never_starts_a_card(self):
        for owner in ("1000:0", "0:1234"):
            with self.subTest(owner=owner):
                self.setUp()
                self.ops.snap = SNAP.replace(f"arxcovo-session2 100000 0:0 ", f"arxcovo-session2 100000 {owner} ")
                self.assert_refused_at_start("grant_missing")

    def test_owner_revoke_as_a_card_completes_keeps_the_card(self):
        codes = []

        def on_poll(handle):
            if not codes:
                codes.append(self.runner.cmd_revoke())  # lock held by `next`: busy
        self.ops.behaviors["S6-05"] = {"on_poll": on_poll}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(codes, [runner.EXIT_BUSY])
        self.assertEqual(self.state()["next_index"], 1)
        completed = self.audit()[1]
        self.assertEqual((completed["event"], completed["sudoers_d_status"]),
                         ("completed", "session2_grant_revoked"))
        self.assert_revoked("revoked_after_inflight_finish")

    def test_a_refused_card_launch_aborts_and_revokes(self):
        def refuse(path, log_path):
            raise runner.Refusal(runner.EXIT_REFUSED, "output_dir_custody")
        self.ops.spawn_card = refuse
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(self.state()["next_index"], 0)
        self.assertEqual(self.state()["status"], "aborted")
        self.assert_revoked("revoked_after_aborted")

    def test_grant_in_snapshot_rules(self):
        check = runner.grant_in_snapshot
        self.assertTrue(check(SNAP, "arxcovo-session2", GRANT_SHA))
        self.assertFalse(check(SNAP, "arxcovo-session2", "d0" * 32))
        self.assertFalse(check(SNAP_WITHOUT_GRANT, "arxcovo-session2", GRANT_SHA))
        self.assertFalse(check(SNAP + "\n" + GRANT_LINE, "arxcovo-session2", GRANT_SHA))
        self.assertFalse(check(SNAP.replace(" 440 ", " 640 "), "arxcovo-session2", GRANT_SHA))
        for owner in ("1000:0", "0:1234", "1000:1000"):
            drifted = SNAP.replace("arxcovo-session2 100000 0:0 ", f"arxcovo-session2 100000 {owner} ")
            self.assertFalse(check(drifted, "arxcovo-session2", GRANT_SHA))
            self.assertTrue(check(drifted, "arxcovo-session2", GRANT_SHA, owner))
        self.assertFalse(check(SNAP + " extra", "arxcovo-session2", GRANT_SHA))

    def test_sudoers_delta_rules(self):
        delta = runner.sudoers_delta
        self.assertEqual(delta(SNAP, SNAP, "arxcovo-session2", GRANT_SHA, False), "unchanged")
        self.assertEqual(delta(SNAP, OTHER_LINE, "arxcovo-session2", GRANT_SHA, False), "CHANGED")
        self.assertEqual(delta(SNAP, OTHER_LINE, "arxcovo-session2", GRANT_SHA, True),
                         "session2_grant_revoked")
        self.assertEqual(delta(GRANT_LINE, "", "arxcovo-session2", GRANT_SHA, True),
                         "session2_grant_revoked")
        self.assertEqual(delta(SNAP, OTHER_LINE, "arxcovo-session2", "d0" * 32, True), "CHANGED")
        self.assertEqual(delta(OTHER_LINE, "", "arxcovo-session2", GRANT_SHA, True), "CHANGED")

    def test_runtime_limit_terms_then_kills_the_verified_group(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": None, "ignore_term": True}
        failed = self.assert_aborted(runner.EXIT_TIMEOUT, "aborted_mid_card", ("S6-05",))
        pid = self.ops.handles[max(self.ops.handles)].pid
        self.assertEqual([s[:2] for s in self.ops.signals], [(pid, TERM), (pid, KILL)])
        self.assertGreater(self.ops.signals[0][2] - 100.0, 5)
        self.assertGreaterEqual(self.ops.signals[1][2] - self.ops.signals[0][2], runner.KILL_GRACE_SECONDS)
        self.assertGreater(failed["elapsed_seconds"], failed["max_runtime_seconds"])

    def test_runtime_limit_stops_after_sigterm_when_the_group_exits(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": None}
        self.assert_aborted(runner.EXIT_TIMEOUT, "aborted_mid_card", ("S6-05",))
        self.assertEqual([s[1] for s in self.ops.signals], [TERM])

    def test_grace_lasts_while_a_worker_lives_after_the_leader_exits(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": None, "workers": (None,)}  # worker ignores TERM
        self.assert_aborted(runner.EXIT_TIMEOUT, "aborted_mid_card", ("S6-05",))
        (_, sig1, t1), (_, sig2, t2) = self.ops.signals
        self.assertEqual((sig1, sig2), (TERM, KILL))
        self.assertGreaterEqual(t2 - t1, runner.KILL_GRACE_SECONDS)

    def test_a_timeout_ends_only_when_the_whole_group_is_gone(self):
        """The leader ends at SIGTERM; its child cannot be killed, e.g. stuck in the kernel."""
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": None, "workers": (None,), "ignore_kill": True}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REVOKE_INCOMPLETE)
        self.assert_kept_for_the_card("in_flight")
        self.assertEqual(self.audit()[-1]["settle_error"], "card_survives_kill")
        handle = self.ops.handles[max(self.ops.handles)]
        handle.ignore_kill = False
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertFalse(handle.workers[0].alive())

    def test_a_leader_that_ends_past_the_limit_leaves_no_child_running(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": 5.01, "rc": 1, "workers": (None,)}
        failed = self.assert_aborted(runner.EXIT_TIMEOUT, "aborted_mid_card", ("S6-05",))
        self.assertEqual((failed["exit_code"], [s[1] for s in self.ops.signals]), (1, [TERM, KILL]))
        self.assertFalse(self.ops.handles[max(self.ops.handles)].workers[0].alive())

    def test_a_card_that_fails_before_its_limit_leaves_no_child_running(self):
        self.ops.behaviors["S6-05"] = {"rc": 3, "workers": (None,)}
        failed = self.assert_aborted(runner.EXIT_CARD_FAILED, spawned=("S6-05",))
        self.assertEqual((failed["exit_code"], [s[1] for s in self.ops.signals]), (3, [TERM, KILL]))
        self.assertFalse(self.ops.handles[max(self.ops.handles)].workers[0].alive())

    def test_a_card_that_succeeds_as_its_limit_passes_is_completed(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": 5.01}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual((self.state()["next_index"], self.ops.signals), (1, []))

    def test_grace_ends_without_sigkill_when_the_last_worker_exits(self):
        self.set_runtime(0, 5)
        self.ops.behaviors["S6-05"] = {"runtime": None, "workers": (3.0,)}
        self.assert_aborted(runner.EXIT_TIMEOUT, "aborted_mid_card", ("S6-05",))
        self.assertEqual([s[1] for s in self.ops.signals], [TERM])

    def test_terminate_reports_each_outcome(self):
        handle = self.start_in_flight(elapsed=700, behavior={"runtime": None, "workers": (None,)})
        inflight = self.state()["in_flight"]
        start = self.ops.mono
        self.assertEqual(runner.terminate_verified_group(self.ops, inflight), "killed")
        self.assertGreaterEqual(self.ops.signals[-1][2] - start, runner.KILL_GRACE_SECONDS)
        self.assertFalse(handle.workers[0].alive())

    def test_expiry_or_wrong_boot_refuses_before_any_card(self):
        self.ops.mono += self.runner.plan.expires_utc_epoch - NOW + 1
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.spawned, [])
        self.assert_revoked("refused_expired")
        self.setUp()
        self.ops.boot = "0a0b0c0d-0000-4000-8000-0000000000ff"
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.spawned, [])
        self.setUp()
        self.ops.paths.add(self.runner.marker_path)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.spawned, [])

    def test_expiry_marker_during_a_card_revokes_after_it_finishes(self):
        self.ops.behaviors["S6-05"] = {"on_poll": lambda h: self.ops.paths.add(self.runner.marker_path)}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.signals, [])
        self.assertEqual(self.state()["next_index"], 1)
        self.assert_revoked("revoked_after_inflight_finish")

    def test_busy_lock_refuses_without_changes(self):
        before = self.ops.state_bytes
        self.ops.lock_busy = 1
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_BUSY)
        self.assertEqual(self.ops.state_bytes, before)
        self.assertIn(self.runner.plan.sudoers_path, self.ops.paths)

    def test_dead_next_with_a_live_card_is_stopped_only_after_its_limit_by_next(self):
        self.start_in_flight(elapsed=10)
        grant_while_waiting = []
        self.ops.on_sleep = lambda: grant_while_waiting.append(
            self.runner.plan.sudoers_path in self.ops.paths)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(self.ops.spawned, [])
        self.assertEqual(set(grant_while_waiting), {False})
        (pgid, sig, at), = self.ops.signals
        self.assertEqual((pgid, sig), (5000, TERM))
        self.assertGreater(at - (100.0 - 10), 600)
        aborted = [r for r in self.audit() if r.get("event") == "aborted_mid_card"][0]
        self.assertEqual((aborted["failed_card"], aborted["recovery_card"], aborted["stale_from"]),
                         ("S6-07", "S6-rollback-legacy", "next"))
        self.assertEqual(self.state()["status"], "aborted_mid_card")
        self.assert_revoked("revoked_after_aborted_mid_card")

    def test_dead_next_with_a_live_card_is_stopped_by_the_timer_after_its_limit(self):
        self.start_in_flight(elapsed=10, behavior={"runtime": None, "workers": (None,)})
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        (_, sig1, t1), (_, sig2, t2) = self.ops.signals
        self.assertEqual((sig1, sig2), (TERM, KILL))
        self.assertGreater(t1 - (100.0 - 10), 600)
        self.assertGreaterEqual(t2 - t1, runner.KILL_GRACE_SECONDS)
        self.assert_revoked("aborted_mid_card")
        last = self.audit()[-1]
        self.assertEqual((last["failed_card"], last["recovery_card"]),
                         ("S6-07", "S6-rollback-legacy"))
        self.assertIsNone(self.state()["in_flight"])

    def test_dead_next_whose_card_already_exited_is_recorded_without_signals(self):
        self.start_in_flight(elapsed=10, behavior={"runtime": 1.0})
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual(self.ops.signals, [])
        aborted = [r for r in self.audit() if r.get("event") == "aborted_mid_card"][0]
        self.assertEqual(aborted["signal"], "already_exited")
        self.assert_revoked("aborted_mid_card")

    def test_owner_revoke_settles_a_dead_next_card_first(self):
        self.start_in_flight(elapsed=10)
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_OK)
        self.assertEqual([s[1] for s in self.ops.signals], [TERM])
        self.assert_revoked("revoked_by_owner")
        self.assertEqual(self.audit()[-1]["failed_card"], "S6-07")

    def test_stale_in_flight_from_a_crash_aborts(self):
        state = self.state()
        state["in_flight"] = {"card_id": "S6-05", "recovery_card": "S6-05-rollback",
                              "child_pid": None, "exec_copy": "/x/S6-05.sh"}
        self.ops.state_bytes = runner.encode_state(state)
        self.assert_aborted(runner.EXIT_REFUSED, "aborted_mid_card")

    def test_nonce_reuse_across_cards_aborts(self):
        plan = self.runner.plan
        review = review_bytes("S6-06")
        self.ops.owner_files[f"{plan.issued_dir}/S6-06-issued.sh"] = issue(review, nonce(1))
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(self.ops.spawned, ["S6-05"])
        self.assertEqual(self.state()["status"], "aborted")

    def test_state_is_bound_to_the_plan(self):
        state = runner.initial_state("0" * 64, GRANT_SHA)
        with self.assertRaises(runner.Refusal):
            runner.decode_state(runner.encode_state(state), self.runner.plan, self.runner.plan_sha256)
        state = runner.initial_state(self.runner.plan_sha256, GRANT_SHA)
        for mutate in (lambda s: s.update(extra=1), lambda s: s.update(next_index=5),
                       lambda s: s.update(status="paused"), lambda s: s.update(expired=0),
                       lambda s: s.update(grant_sha256="A7" * 32), lambda s: s.update(grant_sha256="")):
            bad = dict(state)
            mutate(bad)
            with self.assertRaises(runner.Refusal):
                runner.decode_state(runner.encode_state(bad), self.runner.plan, self.runner.plan_sha256)
        with self.assertRaises(runner.Refusal):
            runner.decode_state(b"{", self.runner.plan, self.runner.plan_sha256)

    def test_check_verdict_needs_a_pass_and_refuses_unknown_lines(self):
        for output in (b"pass a\n", b"pass a\nunknown b\n", b"unknown b\npass a\n",
                       b"pass refuse\n", b"pass name_with=value\n"):
            self.assertIsNone(runner.check_verdict(output), output)
        frame = runner.output_frame("S6-05", "S6-05.0123456789abcdef.log", 0, "complete", 7,
                                    b"pass a\n")
        for output, reason in (
                (b"", "check_output_empty_or_cut"), (b"pass a", "check_output_empty_or_cut"),
                (b"pass a\npass b", "check_output_empty_or_cut"),
                (b"pass a\nrefuse b\n", "check_refused"), (b"refuse\n", "check_refused"),
                (b"unknown a\n", "check_passed_nothing"),
                (b"\n", "check_output_unknown_line"), (b"pass a\n\n", "check_output_unknown_line"),
                (b"pass\n", "check_output_unknown_line"), (b"pass \n", "check_output_unknown_line"),
                (b" pass a\n", "check_output_unknown_line"), (b"PASS a\n", "check_output_unknown_line"),
                (b"pass a\n  refuse x\n", "check_output_unknown_line"),
                (b"pass a\nrefused y\n", "check_output_unknown_line"),
                (b"pass a\nrefuse\tb\n", "check_output_unknown_line"),
                (frame, "check_output_unknown_line"), (b"pass a\n" + frame, "check_output_unknown_line"),
                (frame + b"pass a\n", "check_output_unknown_line")):
            self.assertEqual(runner.check_verdict(output), reason, output)

    def test_next_refuses_every_check_output_that_is_not_a_pass(self):
        for output in (b"", b"pass a", b"all good\n", b"unknown a\n", b"pass a\nrefuse b\n"):
            with self.subTest(output=output):
                self.setUp()
                self.ops.check = (0, output)
                self.assert_aborted(runner.EXIT_REFUSED)

    # what the text of a card may name, checked again by `next` itself
    def test_next_refuses_a_card_text_the_plan_rules_forbid(self):
        for line, why in ((b"cat /home/owner/step6/bundle/x\n", "writable by the owner login"),
                          (b"cat /srv/test/x; cat /tmp/x\n", "writable by the owner login"),
                          (b"AUDIT_NOTE=\n", "open value AUDIT_NOTE"),
                          (b"cat /var/lib/arxcovo-session2-inputs/other\n", "is not a plan input"),
                          (b"arxd sign-activation\n", "may sign an activation")):
            with self.subTest(line=line):
                self.setUp()
                review = review_bytes("S6-05") + line
                plan_dict = make_plan()
                plan_dict["cards"][0]["review_sha256"] = hashlib.sha256(review).hexdigest()
                self.setUp(plan_dict)
                plan = self.runner.plan
                self.ops.files[f"{plan.review_dir}/S6-05.sh"] = review
                self.ops.owner_files[f"{plan.issued_dir}/S6-05-issued.sh"] = issue(review, nonce(1))
                failed = self.assert_aborted(runner.EXIT_REFUSED)
                self.assertIn(why, failed["refusal"])

    def test_next_starts_no_card_whose_deadline_could_end_after_the_grant(self):
        ttl = 4 * 3600 - 60  # what is left at NOW; the card itself may run 600 s
        for seconds, starts in ((ttl - 600, True), (ttl - 599, False)):
            with self.subTest(seconds=seconds):
                review = review_bytes("S6-05") + b"PREPARATION_LIFETIME_SECONDS=%d\n" % seconds
                plan_dict = make_plan()
                plan_dict["cards"][0]["review_sha256"] = hashlib.sha256(review).hexdigest()
                self.setUp(plan_dict)
                plan = self.runner.plan
                self.ops.files[f"{plan.review_dir}/S6-05.sh"] = review
                self.ops.owner_files[f"{plan.issued_dir}/S6-05-issued.sh"] = issue(review, nonce(1))
                code = self.runner.cmd_next()
                self.assertEqual(self.ops.spawned, ["S6-05"] if starts else [])
                self.assertEqual(code, runner.EXIT_OK if starts else runner.EXIT_EXPIRED)
                if not starts:
                    self.assert_revoked("refused_expired")
                    self.assertEqual(self.audit()[-1]["refusal"], "card_deadline_after_grant")

    def test_too_little_time_for_a_later_deadline_stops_the_first_card(self):
        """Before the test directory is handed over, not two cards later."""
        for seconds, starts in ((4 * 3600 - 60 - 1800, True), (4 * 3600 - 60 - 1799, False)):
            with self.subTest(seconds=seconds):
                review = review_bytes("S6-10") + b"PREPARATION_LIFETIME_SECONDS=%d\n" % seconds
                plan_dict = make_plan(shape="G2")
                plan_dict["cards"][2]["review_sha256"] = hashlib.sha256(review).hexdigest()
                self.setUp(plan_dict)
                self.ops.files[f"{self.runner.plan.review_dir}/S6-10.sh"] = review
                self.assertEqual(self.runner.cmd_next(),
                                 runner.EXIT_OK if starts else runner.EXIT_EXPIRED)
                self.assertEqual(self.ops.spawned, ["S6-08-handover"] if starts else [])
                if not starts:
                    last = self.audit()[-1]
                    self.assertEqual((last["refused_card"], last["refusal"], last["recovery_card"]),
                                     ("S6-08-handover", "card_deadline_after_grant",
                                      "S6-10-stop-recovery"))

    def test_a_changed_later_review_copy_stops_the_first_card(self):
        self.ops.files[f"{self.runner.plan.review_dir}/S6-08.sh"] += b"#\n"
        self.assertEqual(self.assert_aborted(runner.EXIT_REFUSED)["refusal"], "review_digest_mismatch")

    def test_the_real_card_check_is_the_one_next_calls(self):
        self.assertIs(self.runner.check_card_text, schema.check_card_text)

    # both clocks
    def test_a_wall_clock_set_back_gains_no_time(self):
        ttl = self.runner.plan.expires_utc_epoch - NOW
        for offset in (-ttl, -3600):  # past the deadline since boot, but not by the wall clock
            with self.subTest(offset=offset):
                self.setUp()
                self.ops.mono += ttl + 1
                self.ops.wall_offset = offset
                self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
                self.assertEqual(self.ops.spawned, [])
                self.assert_revoked("refused_expired")

    def test_a_wall_clock_outside_the_grant_or_a_boot_clock_before_it_refuses(self):
        for change in (lambda: setattr(self.ops, "wall_offset", 5 * 3600),
                       lambda: setattr(self.ops, "wall_offset", -61),
                       lambda: setattr(self.ops, "boottime", lambda: BOOTTIME - 61)):
            self.setUp()
            change()
            self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
            self.assertEqual(self.ops.spawned, [])
            self.assert_revoked("refused_expired")

    def test_the_wall_clock_set_back_during_check_never_starts_the_card(self):
        ttl = self.runner.plan.expires_utc_epoch - NOW

        def late():
            self.ops.mono += ttl + 1
            self.ops.wall_offset = -ttl
        self.ops.on_check = late
        self.assert_refused_at_start("deadline_passed")

    # a full disk or no memory
    def test_a_host_error_before_the_launch_revokes_the_grant(self):
        for name in ("write_exec_copy", "read_root_file", "run"):
            for error in (OSError(errno.ENOSPC, "injected"), OSError(errno.ENOMEM, "injected"),
                          MemoryError("injected")):
                with self.subTest(operation=name, error=repr(error)):
                    self.setUp()
                    setattr(self.ops, name, mock.Mock(side_effect=error))
                    self.assert_aborted(runner.EXIT_REFUSED)

    def test_revoke_removes_the_grant_and_the_inputs_when_no_tool_can_start(self):
        ops = self.ops
        ops.visudo_check = lambda: 126
        ops.systemctl = lambda *args: 126
        rc, written = self.capture(self.runner.cmd_revoke)
        self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
        self.assertFalse(self.artifacts & ops.paths)
        self.assertIn("revoke_incomplete", written)
        self.assertEqual(self.audit()[-1]["visudo_rc"], 126)

    def test_every_audit_line_names_the_shape_and_the_reviewed_evidence(self):
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_OK)
        self.assertEqual(len(self.audit()), 2)
        for record in self.audit():
            self.assertEqual((record["shape"], record["reviewed_evidence_sha256"]),
                             ("G1", "f4" * 32))

    # revoke verb
    def test_owner_revoke_cleans_up(self):
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_OK)
        self.assert_revoked("revoked_by_owner")

    def test_owner_revoke_during_a_card_removes_the_grant_and_defers_cleanup(self):
        self.ops.lock_busy = 1
        self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_BUSY)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertIn(self.runner.marker_path, self.ops.paths)
        self.assertEqual(self.audit()[-1]["event"], "revoke_pending_inflight")

    # timer expiry
    def start_in_flight(self, elapsed, behavior=None):
        handle = FakeHandle(self.ops, 5000, behavior or {"runtime": None})
        self.ops.handles[5000] = handle
        state = self.state()
        state["in_flight"] = {"card_id": "S6-07", "child_pid": 5000, "child_pgid": 5000,
                              "child_starttime_ticks": 6000, "started_monotonic_s": self.ops.mono - elapsed,
                              "max_runtime_seconds": 600, "recovery_card": "S6-rollback-legacy"}
        self.ops.state_bytes = runner.encode_state(state)
        return handle

    def test_timer_expiry_without_a_card_revokes(self):
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assert_revoked("revoked_by_timer")
        self.assertEqual(self.ops.signals, [])

    def live_next_finishes_after(self, waits, handle):
        """The lock is held by a live `next`; it clears in_flight as it releases."""
        seen = []

        def on_wait():
            seen.append(self.runner.plan.sudoers_path in self.ops.paths)
            if self.ops.lock_busy == 0:
                state = self.state()
                state["in_flight"] = None
                self.ops.state_bytes = runner.encode_state(state)
                handle.reaped = True
        self.ops.lock_busy = waits
        self.ops.on_lock_wait = on_wait
        return seen

    def test_timer_expiry_never_kills_a_card_within_its_runtime(self):
        handle = self.start_in_flight(elapsed=10)
        grant_seen = self.live_next_finishes_after(30, handle)
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual(self.ops.signals, [])
        self.assertEqual(set(grant_seen), {False}, "grant must be gone while waiting")
        self.assert_revoked("revoked_by_timer_after_inflight_finish")

    def test_timer_expiry_kills_only_after_the_card_limit(self):
        handle = self.start_in_flight(elapsed=590, behavior={"runtime": None, "ignore_term": True})
        self.live_next_finishes_after(30, handle)
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual([s[:2] for s in self.ops.signals], [(5000, TERM), (5000, KILL)])
        started = self.ops.mono  # monotonic advanced through the wait
        self.assertGreater(self.ops.signals[0][2] - (100.0 - 590), 600)
        self.assertLess(self.ops.signals[0][2], started)
        self.assert_revoked("aborted_mid_card")
        last = self.audit()[-1]
        self.assertEqual((last["failed_card"], last["recovery_card"]), ("S6-07", "S6-rollback-legacy"))

    def test_timer_expiry_never_signals_a_reused_pid(self):
        handle = self.start_in_flight(elapsed=700)
        self.ops.stat_override = {5000: ("S", 5000, 9999)}
        self.live_next_finishes_after(3, handle)
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual(self.ops.signals, [])

    def test_terminate_refuses_a_foreign_process_group(self):
        self.start_in_flight(elapsed=700)
        inflight = self.state()["in_flight"]
        self.ops.stat_override = {5000: ("S", 5001, 6000)}
        self.assertEqual(runner.terminate_verified_group(self.ops, inflight), "gone")
        self.assertEqual(self.ops.signals, [])

    def test_timer_does_not_wait_forever_for_a_holder_without_a_card(self):
        for state in ("no_card", "unreadable", "card_past_its_limit"):
            with self.subTest(state=state):
                self.setUp()
                self.ops.lock_busy = 5000
                if state == "unreadable":
                    self.ops.state_bytes = b"{"
                elif state == "card_past_its_limit":
                    self.start_in_flight(elapsed=700)
                started = self.ops.mono
                rc, written = self.capture(self.runner.cmd_timer_expire)
                self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                self.assertLess(self.ops.mono - started, runner.LOCK_WAIT_SECONDS + 30)
                if state == "no_card":
                    self.assertFalse(self.artifacts & self.ops.paths)
                else:  # the holder's record is not ours to settle: the service tries again
                    self.assert_kept_for_the_card(
                        "in_flight" if state == "card_past_its_limit" else "no_readable_record")
                self.assertIn("lock_failed error=lock_holder_stuck", written)
                self.assertEqual(bool(self.ops.signals), state == "card_past_its_limit")

    # one rule: `next` either runs exactly the reviewed card or removes the grant
    def fault_at(self, target, exc, stays_broken=False):
        """Count every host operation `next` asks for; the `target`-th raises. With
        `stays_broken` every later one raises too, except those that remove the
        grant and pass the time. Returns the list of operations seen."""
        seen = []

        def wrap(name, original):
            def operation(*args, **kwargs):
                seen.append(name)
                broken = len(seen) - 1 == target or (
                    stays_broken and len(seen) - 1 > target
                    and name not in ("unlink", "sleep", "monotonic"))
                if broken:
                    raise exc
                return original(*args, **kwargs)
            return operation
        for name in dir(runner.PosixOps):
            if not name.startswith("_"):
                setattr(self.ops, name, wrap(name, getattr(self.ops, name)))
        return seen

    def assert_the_rule(self, code, index):
        """After one `next` for card `index`, whatever happened inside it."""
        spawned = self.ops.spawned
        self.assertLessEqual(len(spawned), index + 1, "a card started twice")
        if self.runner.plan.sudoers_path in self.ops.paths:
            state = self.state()
            self.assertEqual((code, len(spawned), state["next_index"], state["status"],
                              state["in_flight"]), (runner.EXIT_OK, index + 1, index + 1, "active",
                                                    None), "the grant outlived a failure")
        elif index < len(CARD_IDS) - 1:
            self.assertNotEqual(code, runner.EXIT_OK)
        if len(spawned) == index + 1:
            handle = self.ops.handles[max(self.ops.handles)]
            named = [r for r in self.audit() if r.get("failed_card") == spawned[-1]
                     or (r.get("card_id") == spawned[-1])]
            self.assertTrue(not handle.alive() or self.state()["in_flight"],
                            "a live card nobody will settle")
            return bool(named)
        return True

    def test_a_fault_at_any_step_runs_the_card_or_removes_the_grant(self):
        for index in (0, len(CARD_IDS) - 1):
            def prepare(index=index):
                self.setUp()
                for _ in range(index):
                    self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
                self.ops.behaviors[CARD_IDS[index]] = {"runtime": 2}
            prepare()
            steps = self.fault_at(None, None)
            self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
            total = len(steps)
            self.assertGreater(total, 35)
            for stays_broken in (False, True):
                for exc in (OSError(errno.EIO, "x"), FileNotFoundError(errno.ENOENT, "x"),
                            MemoryError(), RuntimeError("x"), runner.Refusal(70, "x")):
                    for target in range(total):
                        with self.subTest(card=index, target=target, step=steps[target],
                                          exc=type(exc).__name__, stays_broken=stays_broken):
                            prepare()
                            self.fault_at(target, exc, stays_broken)
                            code = self.runner.cmd_next()
                            named = self.assert_the_rule(code, index)
                            if not stays_broken:
                                self.assertTrue(named, "no record names the card")

    def test_a_card_that_cannot_be_supervised_is_settled(self):
        """An error while the card runs: the grant goes at once, the card runs on to
        its end or its own limit, and the record names it with its recovery card."""
        for runtime in (30, None):
            with self.subTest(runtime=runtime):
                self.setUp()

                def on_poll(handle):
                    raise RuntimeError("injected")
                self.ops.behaviors["S6-05"] = {"on_poll": on_poll, "runtime": runtime}
                self.assertEqual(self.runner.cmd_next(), runner.EXIT_CARD_FAILED)
                self.assert_marked_then_unlinked()
                self.assertEqual(bool(self.ops.signals), runtime is None)
                last = self.audit()[-1]
                self.assertEqual((last["failed_card"], last["recovery_card"],
                                  last["runner_error"]),
                                 ("S6-05", "S6-05-rollback", "RuntimeError"))
                self.assertEqual(self.state()["status"], "aborted_mid_card")

    def test_an_unusable_or_ended_state_removes_the_grant(self):
        good = self.state()
        ended = [(status, runner.encode_state(dict(good, status=status)))
                 for status in runner.STATUSES if status != "active"]
        damaged = (("missing", None), ("empty", b""), ("cut", self.ops.state_bytes[:40]),
                   ("not_an_object", b"[]\n"), ("nested", b"[" * 200000),
                   ("other_plan", runner.encode_state(dict(good, plan_sha256="0" * 64))),
                   ("bad_index", runner.encode_state(dict(good, next_index=99))))
        for name, data in (*damaged, *ended):
            with self.subTest(state=name):
                self.setUp()
                self.ops.state_bytes = data
                code = self.runner.cmd_next()
                self.assertEqual(self.ops.spawned, [])
                self.assert_marked_then_unlinked()
                if (name, data) in damaged:  # who can tell whether a card runs?
                    self.assertEqual(code, runner.EXIT_REVOKE_INCOMPLETE)
                    self.assert_kept_for_the_card("no_readable_record")
                    self.assertEqual(self.ops.state_bytes, data, "evidence was overwritten")
                else:
                    self.assertEqual(code, runner.EXIT_REFUSED)
                    self.assertFalse(self.artifacts & self.ops.paths)

    def test_a_lock_that_cannot_be_taken_removes_the_grant(self):
        for fault in (OSError(errno.EIO, "x"), runner.Refusal(70, "path_walk_failed")):
            self.setUp()
            self.ops.lock_fault = fault
            self.assertEqual(self.runner.cmd_next(), runner.EXIT_REVOKE_INCOMPLETE)
            self.assertFalse(self.artifacts & self.ops.paths)
            self.assertEqual(self.ops.spawned, [])

    def test_a_runner_killed_at_any_step_never_leaves_a_card_unnamed_or_run_twice(self):
        class Killed(BaseException):
            pass
        steps = self.fault_at(None, None)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        for verb in ("next", "timer_expire", "revoke"):
            for target in range(len(steps)):
                with self.subTest(verb=verb, target=target, step=steps[target]):
                    self.setUp()
                    pristine = {name: getattr(self.ops, name) for name in dir(runner.PosixOps)
                                if not name.startswith("_")}
                    self.fault_at(target, Killed())
                    self.ops.behaviors["S6-05"] = {"runtime": 20}
                    try:
                        self.runner.cmd_next()
                    except Killed:
                        pass
                    vars(self.ops).update(pristine)
                    self.ops.locked = False  # the kernel drops a dead process's lock
                    ran, done = list(self.ops.spawned), self.state()["next_index"]
                    getattr(self.runner, f"cmd_{verb}")()
                    self.assertLessEqual(self.ops.spawned.count("S6-05"), 1)
                    if ran and not done:
                        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
                        self.assertFalse(self.ops.handles[max(self.ops.handles)].alive())
                        self.assertTrue([r for r in self.audit()
                                         if r.get("event") == "aborted_mid_card"
                                         and r["failed_card"] == "S6-05"
                                         and r["recovery_card"] == "S6-05-rollback"])

    # one rule for the cleanup: never while a card may run that nobody has settled
    def assert_kept_for_the_card(self, why):
        grant = self.runner.plan.sudoers_path
        self.assertNotIn(grant, self.ops.paths)
        self.assertEqual(self.artifacts - {grant} - self.ops.paths, set(), "needed to settle it")
        self.assertIn(("start", "--no-block", runner.TIMER_SERVICE), self.ops.systemctl_calls)
        self.assertNotIn("stop", [call[0] for call in self.ops.systemctl_calls])
        if self.audit():
            last = self.audit()[-1]
            self.assertEqual((last["revocation"], last["unsettled"]), ("incomplete", why))

    def start_provisional(self):
        """A card whose runner died before it could record the PID."""
        handle = self.start_in_flight(elapsed=595)
        self.ops.card_paths[5000] = "/x/S6-07.sh"
        state = self.state()
        state["in_flight"].update(child_pid=None, child_pgid=None, child_starttime_ticks=None,
                                  exec_copy="/x/S6-07.sh")
        self.ops.state_bytes = runner.encode_state(state)
        return handle

    def test_an_unsettled_card_keeps_its_record_and_all_that_can_settle_it(self):
        def blind(*args):
            raise OSError(errno.EMFILE, "injected")

        def poll(handle):
            self.ops.group_members = blind
            raise RuntimeError("injected")
        # (verb, does this `next` start the card itself?)
        for verb, own in (("next", False), ("next", True), ("revoke", False),
                          ("timer_expire", False)):
            with self.subTest(verb=verb, own=own):
                self.setUp()
                card = "S6-05" if own else "S6-07"
                if own:
                    self.ops.behaviors[card] = {"on_poll": poll, "runtime": None}
                else:
                    self.start_in_flight(elapsed=10)
                    self.ops.group_members = blind
                self.assertEqual(getattr(self.runner, f"cmd_{verb}")(),
                                 runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_kept_for_the_card("in_flight")
                state, last = self.state(), self.audit()[-1]
                self.assertEqual((state["in_flight"]["card_id"], state["status"],
                                  state["expired"], state["revoked_event"]),
                                 (card, "active", True, None))
                self.assertEqual(last["failed_card"], card)
                self.assertIn("rollback", last["recovery_card"])
                self.assertEqual(last["settle_error"], "EMFILE")
                self.assertNotIn("refused_card", last)
                self.assertTrue(all(h.alive() for h in self.ops.handles.values()))
                # the timer's service, once /proc can be read again
                del self.ops.group_members
                self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
                self.assertFalse(any(h.alive() for h in self.ops.handles.values()))
                self.assert_revoked("aborted_mid_card")
                self.assertEqual(self.state()["status"], "aborted_mid_card")

    def test_a_revocation_that_fails_itself_hands_over_to_the_timer_service(self):
        def fault():
            raise OSError(errno.EMFILE, "injected")
        for verb in ("next", "revoke", "timer_expire", "boot_cleanup"):
            with self.subTest(verb=verb):
                self.setUp()
                self.ops.visudo_check, self.ops.check = fault, (1, b"pass a\n")
                self.assertEqual(getattr(self.runner, f"cmd_{verb}")(), runner.EXIT_REVOKE_INCOMPLETE)
                self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
                self.assertEqual(self.audit()[-1]["event"], "revoke_failed")
                self.assertEqual(self.ops.systemctl_calls,
                                 [("start", "--no-block", runner.TIMER_SERVICE)])

    def test_a_card_that_survives_the_kill_or_a_damaged_record_is_not_settled(self):
        for name in ("survivor", "record"):
            with self.subTest(name=name):
                self.setUp()
                self.start_in_flight(700, {"runtime": None, "ignore_term": True,
                                           "ignore_kill": name == "survivor"})
                if name == "record":
                    state = self.state()
                    state["in_flight"]["child_starttime_ticks"] = "6000"
                    self.ops.state_bytes = runner.encode_state(state)
                self.assertEqual(self.runner.cmd_revoke(), runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_kept_for_the_card("in_flight")
                self.assertEqual(self.audit()[-1]["settle_error"], {
                    "survivor": "card_survives_kill", "record": "in_flight_record"}[name])

    def test_the_runner_stays_until_no_card_can_run(self):
        """The next install archives any record, readable or not. It relies on this alone:
        the runner's directory is gone only when no card can run any more."""
        for alive in (True, False):
            for damage in (False, True):
                for verb in ("next", "revoke", "timer_expire", "boot_cleanup"):
                    with self.subTest(alive=alive, damage=damage, verb=verb):
                        self.setUp()
                        handle = self.start_in_flight(700, {
                            "runtime": None if alive else 0, "ignore_term": True, "ignore_kill": True})
                        if damage:
                            self.ops.state_bytes = b"{"
                        if verb == "boot_cleanup":  # the kernel took the card with it
                            self.ops.handles.clear()
                        getattr(self.runner, f"cmd_{verb}")()
                        known_dead = verb == "boot_cleanup" or not (alive or damage)
                        self.assertEqual(handle.alive(), alive)
                        self.assertEqual(self.runner.libexec_dir in self.ops.paths, not known_dead)
                        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
                        if damage:
                            self.assertEqual(self.ops.state_bytes, b"{", "the record is evidence")

    def test_a_card_in_flight_is_settled_whatever_the_status_says(self):
        for status in runner.STATUSES:
            self.setUp()
            handle = self.start_in_flight(elapsed=595)
            self.ops.state_bytes = runner.encode_state(dict(self.state(), status=status))
            self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
            self.assertFalse(handle.alive())
            self.assert_revoked("revoked_after_aborted_mid_card")
            self.assertEqual(self.audit()[-1]["failed_card"], "S6-07")

    def test_no_fault_at_any_step_abandons_a_live_card(self):
        """Raise at every step of `next`, `revoke` and the timer, with a live card left by a
        dead runner and with a live card of this `next`. While a card lives, its record, the
        units and the runner stay; the timer's service then always settles it."""
        def own():
            self.set_runtime(0, 2)
            self.ops.behaviors["S6-05"] = {"runtime": None}
        cases = [(verb, prepare) for verb in ("next", "revoke", "timer_expire")
                 for prepare in (lambda: self.start_in_flight(elapsed=595), self.start_provisional)]
        abandoned = 0
        for verb, prepare in (*cases, ("next", own)):
            self.setUp()
            prepare()
            steps = self.fault_at(None, None)
            getattr(self.runner, f"cmd_{verb}")()
            for stays_broken in (False, True):
                for exc in (OSError(errno.EMFILE, "x"), MemoryError()):
                    for target in range(len(steps)):
                        with self.subTest(verb=verb, card=prepare, target=target,
                                          step=steps[target], exc=type(exc).__name__,
                                          stays_broken=stays_broken):
                            self.setUp()
                            prepare()
                            pristine = {name: getattr(self.ops, name)
                                        for name in dir(runner.PosixOps) if not name.startswith("_")}
                            self.fault_at(target, exc, stays_broken)
                            code = getattr(self.runner, f"cmd_{verb}")()
                            vars(self.ops).update(pristine)
                            self.ops.locked = False
                            abandoned += self.assert_not_abandoned(code)
        self.assertGreater(abandoned, 100, "the faults never left a card alive")

    def assert_not_abandoned(self, code):
        grant, state = self.runner.plan.sudoers_path, self.state()
        self.assertNotIn(grant, self.ops.paths)
        self.assertNotEqual(code, runner.EXIT_OK if state["in_flight"] else None)
        if state["in_flight"]:
            self.assertEqual(code, runner.EXIT_REVOKE_INCOMPLETE)
            self.assertNotEqual(state["status"], "revoked")
        if not any(h.alive() for h in self.ops.handles.values()):
            return False
        self.assertIsNotNone(state["in_flight"], "nobody knows of the live card")
        self.assertEqual(self.artifacts - {grant} - self.ops.paths, set())
        self.runner.cmd_timer_expire()
        self.assertFalse(any(h.alive() for h in self.ops.handles.values()))
        self.assertIsNone(self.state()["in_flight"])
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertTrue([r for r in self.audit() if r["event"] == "aborted_mid_card"
                         and r["failed_card"] == state["in_flight"]["card_id"]])
        return True

    def test_a_grant_that_ends_just_before_the_launch_starts_nothing(self):
        """The last look comes after the card is on record and right before its start."""
        write = self.ops.write_state

        def write_state(path, data):
            write(path, data)
            if json.loads(data)["in_flight"]:
                self.ops.paths.add(self.runner.marker_path)
        self.ops.write_state = write_state
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_EXPIRED)
        self.assertEqual(self.ops.spawned, [])
        self.assertEqual(self.audit()[-1]["refusal"], "revoked_marker")
        self.assertEqual((self.state()["in_flight"], self.state()["used_nonces"]), (None, []))
        self.assert_revoked("refused_expired")

    def test_nothing_is_written_to_the_caller_before_the_grant_is_settled(self):
        """Every message is kept until the lock is free: in each scenario the first
        write finds the lock released and the drop-in in its final place."""
        cases = {"refused": lambda: setattr(self.ops, "check", (0, b"refuse x\n")),
                 "expired": lambda: setattr(self.ops, "boot", "0" * 36),
                 "failed": lambda: self.ops.behaviors.update({"S6-05": {"rc": 3}}),
                 "marker": lambda: setattr(self.ops, "marker_fault", OSError(errno.EIO, "x")),
                 "state": lambda: setattr(self.ops, "state_bytes", b"{")}
        for name, setup in cases.items():
            for verb in ("next", "revoke", "timer_expire", "boot_cleanup"):
                with self.subTest(case=name, verb=verb):
                    self.setUp()
                    setup()
                    getattr(self.runner, f"cmd_{verb}")()
                    for out in self.ops.out:
                        self.assertFalse(out["locked"])
                        self.assertEqual(out["paths"], self.ops.paths)
                        self.assertEqual(out["state"], self.ops.state_bytes)

    # reboot
    def test_boot_cleanup_revokes_and_names_the_interrupted_card(self):
        self.start_in_flight(elapsed=5)
        self.assertEqual(self.runner.cmd_boot_cleanup(), runner.EXIT_OK)
        self.assert_revoked("revoked_on_reboot")
        self.assertEqual(self.state()["status"], "aborted_mid_card")
        self.assertIsNone(self.state()["in_flight"])
        self.assertEqual(self.audit()[-1]["recovery_card"], "S6-rollback-legacy")
        self.assertEqual(self.ops.signals, [])

    # card output: after the card, `next` copies its log to stdout, framed
    def frames(self):
        return [o for o in self.ops.out if o["stream"] == "stdout"
                and o["data"].startswith(runner.FRAME_BEGIN)]

    def notes(self):
        return b"".join(o["data"] for o in self.ops.out if o["stream"] == "stderr").decode()

    def assert_copied_after_settling(self, code, card="S6-05"):
        """One frame, written once the lock is released and the state, audit
        and drop-in are final; its `result` is the exit code `next` returned,
        and only an exit code of 0 gives a usable hand-off value."""
        (out,) = self.frames()
        self.assertFalse(out["locked"], "copied while holding the lock")
        self.assertEqual(out["state"], self.ops.state_bytes, "state written after the copy")
        self.assertEqual(out["lines"], self.ops.lines, "audit written after the copy")
        self.assertEqual(out["paths"], self.ops.paths, "revocation finished after the copy")
        self.assertEqual(out["seconds"], runner.COPY_SECONDS)
        fields, content = consumer.parse_output_frame(out["data"])
        self.assertEqual((fields["card"], fields["result"], fields["status"], content),
                         (card, str(code), "complete", f"out-{card}\n".encode()))
        self.assertEqual(fields["log"], self.ops.logs[-1].rsplit("/", 1)[1])
        if code == runner.EXIT_OK:
            self.assertEqual(consumer.complete_card_output(out["data"], code), content)
        else:
            with self.assertRaisesRegex(ValueError, f"exit_status_{code}"):
                consumer.complete_card_output(out["data"], code)
        return fields

    def output_scenarios(self):
        """(name, setup, exit code, grant kept, card) for every return path after a launch."""
        def last_card():
            for _ in CARD_IDS[:-1]:
                self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
            self.ops.out.clear()

        def timeout():
            self.set_runtime(0, 5)
            self.ops.behaviors["S6-05"] = {"runtime": None}

        def unrecorded_completion():
            append = self.ops.append_line

            def append_line(path, line):
                if path == self.runner.audit_path and '"event":"completed"' in line:
                    raise OSError(errno.EIO, "audit injected")
                append(path, line)
            self.ops.append_line = append_line
        return (
            ("next_card", lambda: None, runner.EXIT_OK, True, "S6-05"),
            ("last_card", last_card, runner.EXIT_OK, False, CARD_IDS[-1]),
            ("failed", lambda: self.ops.behaviors.update({"S6-05": {"rc": 3}}),
             runner.EXIT_CARD_FAILED, False, "S6-05"),
            ("timeout", timeout, runner.EXIT_TIMEOUT, False, "S6-05"),
            ("sudoers_changed", lambda: self.ops.behaviors.update(
                {"S6-05": {"on_poll": lambda h: setattr(self.ops, "snap", "changed")}}),
             runner.EXIT_CARD_FAILED, False, "S6-05"),
            ("expired_during_card", lambda: self.ops.behaviors.update(
                {"S6-05": {"on_poll": lambda h: self.ops.paths.add(self.runner.marker_path)}}),
             runner.EXIT_EXPIRED, False, "S6-05"),
            ("unrecorded_completion", unrecorded_completion, runner.EXIT_REVOKE_INCOMPLETE, False,
             "S6-05"),
            ("unrecorded_pid", self.fail_writes_with_a_live_card,
             runner.EXIT_CARD_FAILED, False, "S6-05"),
        )

    def test_every_path_after_a_launch_copies_the_card_log_once_all_is_settled(self):
        for name, setup, code, grant_kept, card in self.output_scenarios():
            with self.subTest(path=name):
                self.setUp()
                setup()
                rc, _ = self.capture(self.runner.cmd_next)
                self.assertEqual(rc, code)
                self.assert_copied_after_settling(code, card)
                self.assertEqual(self.runner.plan.sudoers_path in self.ops.paths, grant_kept)
                self.assertFalse(self.ops.locked)
                self.assertIn(code, consumer.LAUNCHED_EXIT_CODES)

    def test_a_failed_copy_changes_no_result_state_audit_or_revocation(self):
        for name, setup, code, grant_kept, card in self.output_scenarios():
            self.setUp()
            setup()
            baseline = self.capture(self.runner.cmd_next)[0]
            expected = (self.ops.state_bytes, self.ops.lines, self.ops.paths, self.ops.spawned)
            for error in ("EPIPE", "timeout", "EIO"):
                with self.subTest(path=name, error=error):
                    self.setUp()
                    setup()
                    self.ops.write_error = error
                    rc, _ = self.capture(self.runner.cmd_next)
                    self.assertEqual((rc, baseline), (code, code))
                    self.assertEqual((self.ops.state_bytes, self.ops.lines, self.ops.paths,
                                      self.ops.spawned), expected)
                    self.assertEqual(len(self.frames()), 1, "the copy is never retried")
                    self.assertIn(f"card_output_copy_failed card={card} error={error}",
                                  self.notes())
                    self.assertEqual(
                        {o["seconds"] for o in self.ops.out if o["stream"] == "stderr"},
                        {runner.NOTE_SECONDS})

    def test_after_a_failed_copy_the_queue_moves_on_without_a_rerun(self):
        self.ops.write_error = "EPIPE"
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.ops.write_error = None
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual(self.ops.spawned, ["S6-05", "S6-06"])
        self.assertEqual(self.state()["next_index"], 2)
        self.assertEqual(consumer.complete_card_output(self.frames()[1]["data"], runner.EXIT_OK),
                         b"out-S6-06\n")

    def test_nothing_is_copied_without_a_launch(self):
        cases = (("check_refused", lambda: setattr(self.ops, "check", (0, b"refuse b\n"))),
                 ("late_marker", lambda: self.ops.paths.add(self.runner.marker_path)),
                 ("spawn_refused", lambda: setattr(self.ops, "spawn_card", lambda p, l: (
                     _ for _ in ()).throw(runner.Refusal(runner.EXIT_REFUSED, "x")))),
                 ("stale_in_flight", lambda: self.start_in_flight(elapsed=700, behavior={
                     "runtime": 0})),
                 ("busy", lambda: setattr(self.ops, "lock_busy", 1)))
        for name, setup in cases:
            with self.subTest(case=name):
                self.setUp()
                setup()
                self.capture(self.runner.cmd_next)
                self.assertEqual(self.frames(), [])
                self.assertEqual(self.ops.reads, [])

    def test_a_live_member_of_the_card_group_withholds_the_log_unread(self):
        self.ops.behaviors["S6-05"] = {"workers": (None,)}  # the leader exits, a child lives on
        rc, _ = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertEqual(self.state()["next_index"], 1)
        self.assertEqual(self.ops.reads, [True], "the log was read although withheld")
        (out,) = self.frames()
        fields, content = consumer.parse_output_frame(out["data"])
        self.assertEqual((fields["status"], fields["copied"], fields["sha256"], content),
                         ("writers_live", "0", "-", b""))
        with self.assertRaisesRegex(ValueError, "status_writers_live"):
            consumer.complete_card_output(out["data"], rc)
        self.assertIn("card_output_not_copied card=S6-05 status=writers_live", self.notes())

    def test_withheld_statuses_copy_nothing_and_say_so(self):
        for status in ("custody", "changed", "unreadable"):
            with self.subTest(status=status):
                self.setUp()
                self.ops.read_status = status
                rc, _ = self.capture(self.runner.cmd_next)
                self.assertEqual(rc, runner.EXIT_OK)
                (out,) = self.frames()
                fields, content = consumer.parse_output_frame(out["data"])
                self.assertEqual((fields["status"], fields["copied"], content), (status, "0", b""))
                self.assertNotIn(b"out-S6-05", out["data"])
                self.assertIn(f"status={status}", self.notes())

    def test_the_cap_is_exact(self):
        cap = runner.MAX_CARD_OUTPUT
        for size, status in ((cap, "complete"), (cap + 1, "truncated_tail")):
            with self.subTest(size=size):
                self.setUp()
                self.ops.card_output["S6-05"] = b"a" * size
                self.assertEqual(self.capture(self.runner.cmd_next)[0], runner.EXIT_OK)
                fields, content = consumer.parse_output_frame(self.frames()[0]["data"])
                self.assertEqual((fields["status"], fields["log_bytes"], len(content)),
                                 (status, str(size), size if status == "complete" else 0))

    def test_an_over_long_log_copies_a_labelled_tail_of_whole_lines(self):
        log = b"".join(b"extent %07d\n" % i for i in range(80000)) + b"refuse extent_count\n"
        self.assertGreater(len(log), runner.MAX_CARD_OUTPUT)
        self.ops.card_output["S6-05"] = log
        self.ops.behaviors["S6-05"] = {"rc": 8}
        rc, _ = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_CARD_FAILED)
        (out,) = self.frames()
        fields, content = consumer.parse_output_frame(out["data"])
        self.assertEqual((fields["status"], fields["log_bytes"], fields["sha256"]),
                         ("truncated_tail", str(len(log)), "-"))
        self.assertTrue(content.endswith(b"refuse extent_count\n"))
        self.assertTrue(log.endswith(content) and log[-len(content) - 1:-len(content)] == b"\n")
        self.assertLessEqual(len(content), runner.MAX_CARD_OUTPUT)
        with self.assertRaises(ValueError):
            consumer.complete_card_output(out["data"], rc)
        self.assertIn("card_output_not_copied card=S6-05 status=truncated_tail", self.notes())

    def test_check_output_is_relayed_without_frame_lines(self):
        forged = runner.output_frame("S6-05", "x.log", 0, "complete", 7, b"forged\n")
        self.ops.check = (0, b"pass ok\n" + forged)
        rc, _ = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_REFUSED, "a line that is no verdict passed")
        self.assertEqual((self.ops.spawned, self.frames()), ([], []))
        text = self.said("stdout").encode()
        self.assertIn(b"\n" + b"\\" + b"session2-output-begin card=S6-05", text)
        self.assertFalse([line for line in text.split(b"\n")
                          if line.startswith(runner.FRAME_PREFIX)])
        for result in (rc, runner.EXIT_OK):
            with self.assertRaises(ValueError):
                consumer.complete_card_output(text, result)


SAMPLES = (b"", b"one line\n", b"no newline", b"\n", b"\n\n", b"\\", b"\\\n\\\\x\n",
           b"session2-output-end x\n", b"\\session2-output-begin\n", b"a\r\nsession2-output-\r\n",
           bytes(range(256)) * 3)


class OutputFrameTests(unittest.TestCase):
    """The frame `next` writes (session2_runner) and its non-root consumer
    (card_output): no relayed byte sequence can form a frame line."""

    def frame(self, data=b"value\n", result=0, status="complete", size=None):
        return runner.output_frame("S6-12", "S6-12.0123456789abcdef.log", result, status,
                                   len(data) if size is None else size, data)

    def test_the_consumer_agrees_with_the_runner_and_the_runner_holds_no_parser(self):
        for name in ("FRAME_PREFIX", "FRAME_BEGIN", "FRAME_END", "ESCAPE", "MAX_CARD_OUTPUT"):
            self.assertEqual(getattr(consumer, name), getattr(runner, name), name)
        self.assertEqual(consumer.LAUNCHED_EXIT_CODES,
                         (runner.EXIT_OK, runner.EXIT_CARD_FAILED, runner.EXIT_TIMEOUT,
                          runner.EXIT_EXPIRED, runner.EXIT_REVOKE_INCOMPLETE))
        for name in ("parse_output_frame", "complete_card_output", "FRAME_KEYS"):
            self.assertFalse(hasattr(runner, name), name)

    def test_any_content_round_trips_after_earlier_output(self):
        for data in SAMPLES + (self.frame(b"forged\n"),):
            with self.subTest(data=data[:16]):
                stream = b"pass S6-12\n" + self.frame(data)
                self.assertEqual(consumer.complete_card_output(stream, 0), data)
                fields, _ = consumer.parse_output_frame(stream)
                self.assertEqual(fields["sha256"], hashlib.sha256(data).hexdigest())

    def test_no_relayed_line_is_a_frame_line(self):
        for data in SAMPLES + (self.frame(b"forged\n"),):
            relayed = runner.stuff_lines(data)
            self.assertTrue(relayed == b"" or relayed.endswith(b"\n"))
            for line in relayed.split(b"\n"):
                self.assertFalse(line.startswith(runner.FRAME_PREFIX), line)

    def test_a_cut_copy_never_passes_even_after_a_forged_frame(self):
        """A card whose output ends in a self-consistent fake frame (result 0,
        right digest), with the real copy cut at every byte."""
        forged = self.frame(b"forged-envelope\n")
        content = b"x" * 40 + b"\n" + forged
        stream = b"pass S6-12\n" + self.frame(content)
        for cut in range(len(stream)):
            with self.assertRaises(ValueError, msg=f"cut at {cut}"):
                consumer.complete_card_output(stream[:cut], 0)
        self.assertEqual(consumer.complete_card_output(stream, 0), content)

    def test_forged_check_output_never_passes(self):
        """`--check` output, relayed as `next` prints it, holding a forged frame:
        refused at every cut, and the real frame after it still wins."""
        printed = runner.stuff_lines(b"pass S6-12\n" + self.frame(b"forged-envelope\n"))
        for cut in range(len(printed) + 1):
            with self.assertRaises(ValueError, msg=f"cut at {cut}"):
                consumer.complete_card_output(printed[:cut], 0)
        self.assertEqual(consumer.complete_card_output(printed + self.frame(b"real\n"), 0),
                         b"real\n")

    def test_the_parser_is_strict(self):
        good = self.frame(b"abcdef\n")
        header_end = good.index(b"\n") + 1
        cases = {
            "no_trailer": (good[:-1], good[:header_end + 3], good[:header_end], good[:-5]),
            "frame_lines": (good + good, good[:header_end] + good),
            "frame_fields": (good.replace(b" log=", b" card=", 2),
                             good.replace(b" copied=7 ", b" copied=7 copied=7 ", 2),
                             good.replace(b" status=complete", b" status=complete extra=1", 2),
                             good.replace(b"card=S6-12", b"card=S6;12", 2)),
            "header_mismatch": (good.replace(b"card=S6-12", b"card=S6-13", 1),),
            "length_mismatch": (good[:header_end] + b"ZZ" + good[header_end:],
                                good[:header_end] + good[header_end + 1:]),
            "bad_escape": (good[:header_end] + b"\\x\n" + good[header_end:],),
            "over_cap": (self.frame(b"a" * (runner.MAX_CARD_OUTPUT + 1)),),
            "result_not_from_a_card": (self.frame(result=70), self.frame(result=1),
                                       self.frame(result="-"), self.frame(result=256)),
            "exit_status_71": (self.frame(result=71),),
            "status_truncated_tail": (self.frame(b"tail\n", status="truncated_tail",
                                                 size=2 ** 20 + 1),),
            "digest_mismatch": (good.replace(hashlib.sha256(b"abcdef\n").hexdigest().encode(),
                                             b"0" * 64),),
        }
        for reason, streams in cases.items():
            for index, stream in enumerate(streams):
                with self.subTest(reason=reason, index=index):
                    status = 71 if reason == "exit_status_71" else 0
                    with self.assertRaisesRegex(ValueError, reason):
                        consumer.complete_card_output(stream, status)
        with self.assertRaisesRegex(ValueError, "result_mismatch"):
            consumer.complete_card_output(self.frame(result=71), 0)


class ConsumerCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s2cli"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def run_cli(self, stream, status, keep_old=True):
        (self.tmp / "next.out").write_bytes(stream)
        out = self.tmp / "card.out"
        if keep_old:
            out.write_bytes(b"stale value from an earlier card\n")
        with mock.patch.object(consumer.sys, "stderr", new=io.StringIO()) as err:
            rc = consumer.main([str(self.tmp / "next.out"), status, str(out)])
        return rc, (out.read_bytes() if out.exists() else None), err.getvalue()

    def frame(self, data, result=0):
        return runner.output_frame("S6-12", "S6-12.0123456789abcdef.log", result, "complete",
                                   len(data), data)

    def test_only_a_complete_copy_from_exit_zero_leaves_a_file(self):
        rc, out, _ = self.run_cli(self.frame(b"envelope\n"), "0")
        self.assertEqual((rc, out), (0, b"envelope\n"))
        for stream, status in ((self.frame(b"envelope\n", 71), "71"),
                               (self.frame(b"envelope\n"), "71"),
                               (self.frame(b"envelope\n")[:-3], "0"),
                               (self.frame(b"envelope\n"), ""),
                               (self.frame(b"envelope\n"), "x")):
            with self.subTest(status=status, end=stream[-8:]):
                rc, out, err = self.run_cli(stream, status)
                self.assertEqual((rc, out), (1, None), "a usable file was left")
                self.assertIn("card_output: refuse", err)
        self.assertEqual(consumer.main([]), 64)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["next.out"])

    def cli(self, *args):
        with mock.patch.object(consumer.sys, "stderr", new=io.StringIO()) as err:
            rc = consumer.main([str(arg) for arg in args])
        return rc, err.getvalue()

    def test_an_out_that_cannot_be_removed_is_named_and_must_not_be_used(self):
        stream = self.tmp / "next.out"
        out = self.tmp / "card.out"
        out.mkdir()  # cannot be unlinked as a file
        (out / "inside").write_bytes(b"x")
        for data, status in ((self.frame(b"envelope\n")[:-3], "0"),  # refused copy
                             (self.frame(b"envelope\n"), "0")):  # complete, but OUT is in the way
            with self.subTest(complete=status and data.endswith(b"\n")):
                stream.write_bytes(data)
                rc, err = self.cli(stream, status, out)
                self.assertEqual(rc, 1)
                self.assertIn(f"{out} could not be removed", err)
                self.assertIn("must not be used", err)
                self.assertTrue(out.is_dir())
                self.assertEqual([p.name for p in self.tmp.iterdir() if ".partial." in p.name],
                                 [], "its own temporary file was left")

    def test_a_temporary_name_this_run_did_not_create_survives_unchanged(self):
        stream = self.tmp / "next.out"
        out = self.tmp / "card.out"
        partial = Path(f"{out}.partial.{os.getpid()}")
        partial.write_bytes(b"not made by this run\n")
        for data in (self.frame(b"envelope\n"), b"garbage\n"):
            with self.subTest(complete=data != b"garbage\n"):
                stream.write_bytes(data)
                rc, err = self.cli(stream, "0", out)
                self.assertEqual(rc, 1)
                self.assertIn("card_output: refuse", err)
                self.assertEqual(partial.read_bytes(), b"not made by this run\n")
                self.assertFalse(out.exists())

    def test_the_exit_status_must_be_ascii_digits(self):
        stream = self.tmp / "next.out"
        stream.write_bytes(self.frame(b"envelope\n"))
        out = self.tmp / "card.out"
        for status in ("\u0660", "\u00b2", "\uff10", "0\n", " 0", "+0", "0000", "-0"):
            with self.subTest(status=status):
                out.write_bytes(b"stale\n")
                rc, err = self.cli(stream, status, out)
                self.assertEqual(rc, 1)
                self.assertIn("refuse exit_status", err)
                self.assertFalse(out.exists())
        self.assertEqual(self.cli(stream, "0", out)[0], 0)

    def real_cli(self, *args, no_descriptor=False):
        """Run the real process with a standard error that cannot be written: its
        reader is closed or, with `no_descriptor`, descriptor 2 is not open."""
        command = [sys.executable, "-I", "-B", consumer.__file__, *map(str, args)]
        if no_descriptor:
            command = ["/bin/sh", "-c", 'exec "$@" 2>&-', "sh", *command]
        reader, writer = os.pipe()
        os.close(reader)
        try:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=writer, timeout=60)
        finally:
            os.close(writer)
        self.assertEqual(proc.stdout, b"")
        return proc.returncode

    def test_a_closed_stderr_does_not_keep_an_old_out_after_a_refusal(self):
        stream, out = self.tmp / "next.out", self.tmp / "card.out"
        stream.write_bytes(self.frame(b"envelope\n")[:-3])
        out.write_bytes(b"stale value from an earlier card\n")
        self.assertEqual(self.real_cli(stream, "0", out), 1)
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["next.out"])

    def test_a_closed_stderr_with_an_out_that_cannot_be_removed_exits_1(self):
        stream, out = self.tmp / "next.out", self.tmp / "card.out"
        out.mkdir()  # cannot be unlinked as a file, nor replaced by one
        for cut in (-3, None):  # refused before, and after, the temporary file exists
            with self.subTest(cut=cut):
                stream.write_bytes(self.frame(b"envelope\n")[:cut])
                self.assertEqual(self.real_cli(stream, "0", out), 1)
                self.assertEqual(sorted(p.name for p in self.tmp.iterdir()),
                                 ["card.out", "next.out"], "its temporary file was left")

    def test_a_closed_stderr_with_a_usage_error_exits_64_and_touches_no_file(self):
        out = self.tmp / "card.out"
        out.write_bytes(b"kept\n")
        self.assertEqual(self.real_cli("next.out", out), 64)
        self.assertEqual(out.read_bytes(), b"kept\n")

    @unittest.skipUnless(os.name == "posix", "needs a shell that closes descriptor 2")
    def test_a_missing_stderr_descriptor_changes_no_cleanup_or_status(self):
        stream, out = self.tmp / "next.out", self.tmp / "card.out"
        stream.write_bytes(self.frame(b"envelope\n")[:-3])
        out.write_bytes(b"stale value from an earlier card\n")
        self.assertEqual(self.real_cli(stream, "0", out, no_descriptor=True), 1)
        self.assertFalse(out.exists())
        self.assertEqual(self.real_cli(no_descriptor=True), 64)
        stream.write_bytes(self.frame(b"envelope\n"))
        self.assertEqual(self.real_cli(stream, "0", out, no_descriptor=True), 0)
        self.assertEqual(out.read_bytes(), b"envelope\n")

    @unittest.skipUnless(hasattr(os, "fchmod") and os.name == "posix", "POSIX modes")
    def test_out_is_0600_whatever_the_umask(self):
        stream = self.tmp / "next.out"
        stream.write_bytes(self.frame(b"envelope\n"))
        out = self.tmp / "card.out"
        old = os.umask(0o277)
        try:
            rc, err = self.cli(stream, "0", out)
        finally:
            os.umask(old)
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)


class BundleTests(unittest.TestCase):
    def test_bundle_inlines_the_schema_and_runs_isolated(self):
        bundled = build_runner.bundle_runner()
        self.assertNotIn(build_runner.BUNDLE_LINE.encode(), bundled)
        self.assertEqual(bundled, build_runner.bundle_runner())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.py"
            path.write_bytes(bundled)
            proc = subprocess.run([sys.executable, "-I", "-B", str(path)], cwd=tmp,
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, runner.EXIT_USAGE, proc.stderr)
            self.assertIn("usage:", proc.stderr)
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                proc = subprocess.run([sys.executable, "-I", "-B", str(path), "next"], cwd=tmp,
                                      capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, runner.EXIT_REFUSED)
                self.assertIn("not_root", proc.stderr)

    def test_bundle_requires_one_import_line(self):
        with self.assertRaises(build_runner.BuildError):
            build_runner.bundle_runner(runner_source="print(1)\n", schema_source="")


@unittest.skipUnless(LINUX, "real POSIX process groups need Linux")
class PosixRunnerTests(unittest.TestCase):
    class Ops(runner.PosixOps):
        def visudo_check(self):
            return 0

        def systemctl(self, *args):
            return 0

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2run"))
        os.chmod(self.root, 0o700)
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.out_dir = Path(tempfile.mkdtemp(prefix="s2out"))
        self.addCleanup(shutil.rmtree, self.out_dir, ignore_errors=True)
        self.devnull = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.devnull)
        poll = mock.patch.object(runner, "POLL_SECONDS", 0.02)
        poll.start()
        self.addCleanup(poll.stop)
        paths = {key: str(self.root) + value for key, value in schema.PRODUCTION_PATHS.items()}
        self.paths = paths
        self.plan_dict = make_plan(paths=paths, bundle_dir=str(self.root / "bundle"),
                                   issued_dir=str(self.root / "issued"),
                                   owner_uid=os.getuid(), owner_gid=os.getgid(),
                                   boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                   issued_utc_epoch=int(time.time()) - 60,
                                   expires_utc_epoch=int(time.time()) + 3600,
                                   issued_boottime_s=max(1, runner.PosixOps().boottime() - 60))

    def write(self, path, data, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(data)
        os.chmod(path, mode)

    def review(self, card_id, body, check=None):
        check = check or f'echo "pass {card_id}"'
        return (f"#!/usr/bin/bash\nset -euo pipefail\nCARD_NONCE_HEX=\n"
                f"CURRENT_BOOT_UUID=\nISSUED_UTC_SECONDS=\n"
                f'if [ "${{1-}}" = --check ]; then {check}; exit 0; fi\n{body}\n').encode()

    def prepare(self, bodies, runtime=600, checks=None):
        checks = checks or {}
        for card in self.plan_dict["cards"]:
            card["review_sha256"] = hashlib.sha256(
                self.review(card["id"], bodies[card["id"]], checks.get(card["id"]))).hexdigest()
            card["max_runtime_seconds"] = runtime
        plan_bytes = encode(self.plan_dict)
        for path in (self.paths["state_dir"], self.paths["review_dir"], self.root / "issued",
                     os.path.dirname(self.paths["cards_log_path"]),
                     os.path.dirname(self.paths["sudoers_path"]),
                     os.path.dirname(self.paths["python_path"])):
            Path(path).mkdir(parents=True, exist_ok=True)
            os.chmod(path, 0o700)
        self.write(self.paths["sudoers_path"], b"fake grant\n", 0o440)
        self.write(self.paths["runner_path"], b"elf", 0o755)
        self.write(self.paths["inputs_dir"] + "/example-input.json", b"{}\n", 0o400)
        self.write(self.paths["large_dir"] + "/example-image", b"image\n", 0o400)
        now = int(time.time())
        for index, card in enumerate(self.plan_dict["cards"]):
            review = self.review(card["id"], bodies[card["id"]], checks.get(card["id"]))
            self.write(f"{self.paths['review_dir']}/{card['id']}.sh", review)
            self.write(f"{self.root}/issued/{card['id']}-issued.sh",
                       issue(review, nonce(index + 1), now, self.plan_dict["boot_id"]))
        ops = self.Ops()
        ops.stdout_fd = self.devnull  # each test that reads the copy points it elsewhere
        run = runner.Runner(plan_bytes, ops, production=False)
        # these cards write under a temporary directory, which the real rule refuses;
        # FakeRunnerTests and test_plan_schema.py cover that rule
        run.check_card_text = lambda review, card, plan: None
        grant = hashlib.sha256(Path(self.paths["sudoers_path"]).read_bytes()).hexdigest()
        ops.write_state(run.state_path, runner.encode_state(runner.initial_state(run.plan_sha256, grant)))
        run.grant_owner = f"{os.getuid()}:{os.getgid()}"  # the test drop-in is not root's
        return run

    def test_every_real_card_runs_then_the_grant_revokes(self):
        bodies = {cid: f"touch {self.root}/ran-{cid}" for cid in CARD_IDS}
        run = self.prepare(bodies)
        for _ in CARD_IDS:
            self.assertEqual(run.cmd_next(), runner.EXIT_OK)
        for cid in CARD_IDS:
            self.assertTrue((self.root / f"ran-{cid}").exists())
        self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))
        self.assertFalse(os.path.lexists(self.paths["review_dir"]))
        self.assertFalse(os.path.lexists(self.paths["inputs_dir"]))
        self.assertFalse(os.path.lexists(self.paths["large_dir"]))
        self.assertFalse(os.path.lexists(os.path.dirname(self.paths["runner_path"])))
        self.assertFalse(os.path.lexists(run.exec_dir))
        st = os.stat(run.state_path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        state = json.loads(Path(run.state_path).read_text())
        self.assertEqual((state["status"], state["revoked_event"]), ("revoked", "complete"))
        audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
        self.assertEqual(sum(1 for r in audit if r.get("event") == "completed"), 4)
        self.assertEqual(len(Path(self.paths["cards_log_path"]).read_text().splitlines()), 5)

    def test_symlinked_or_loose_issued_cards_refuse(self):
        """The one owner file `next` reads: never followed, never waited for."""
        bodies = {cid: "true" for cid in CARD_IDS}
        for mutate in ("symlink", "mode", "hardlink", "pipe", "directory", "empty", "too_large"):
            with self.subTest(mutate=mutate):
                run = self.prepare(bodies)
                issued = self.root / "issued" / "S6-05-issued.sh"
                if mutate == "symlink":
                    target = self.root / "elsewhere.sh"
                    target.write_bytes(issued.read_bytes())
                    os.chmod(target, 0o600)
                    issued.unlink()
                    issued.symlink_to(target)
                elif mutate == "mode":
                    os.chmod(issued, 0o644)
                elif mutate == "hardlink":
                    os.link(issued, self.root / "second-link.sh")
                elif mutate == "empty":
                    issued.write_bytes(b"")
                elif mutate == "too_large":
                    os.truncate(issued, schema.MAX_CARD_BYTES + 1)
                else:
                    issued.unlink()
                    if mutate == "pipe":  # no writer: a blocking open would hang here
                        os.mkfifo(issued, 0o600)
                    else:
                        issued.mkdir(0o700)
                started = time.monotonic()
                self.assertEqual(run.cmd_next(), runner.EXIT_REFUSED)
                self.assertLess(time.monotonic() - started, 5)
                self.assertFalse(os.path.lexists(run.output_dir), "a card started")
                self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))
                shutil.rmtree(self.root)
                self.root.mkdir(mode=0o700)

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_a_full_disk_is_an_error_and_never_a_short_write(self):
        fd = os.open("/dev/full", os.O_WRONLY)
        self.addCleanup(os.close, fd)
        with self.assertRaises(OSError):
            runner.write_all(fd, b"x")

    def test_a_failed_state_write_leaves_no_temporary_file_and_revoke_goes_on(self):
        run = self.prepare({cid: "true" for cid in CARD_IDS})
        before = Path(run.state_path).read_bytes()
        with mock.patch.object(runner, "write_all", side_effect=OSError(errno.ENOSPC, "injected")):
            with self.assertRaises(OSError):
                run.ops.write_state(run.state_path, b"{}\n")
            self.assertEqual([n for n in os.listdir(self.paths["state_dir"]) if n.endswith(".tmp")], [])
            self.assertEqual(Path(run.state_path).read_bytes(), before)
            self.assertEqual(run.cmd_revoke(), runner.EXIT_REVOKE_INCOMPLETE)
        self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))
        for gone in ("inputs_dir", "large_dir", "review_dir"):
            self.assertFalse(os.path.lexists(self.paths[gone]))

    def test_a_tool_that_cannot_start_is_126_not_an_exception(self):
        ops = runner.PosixOps()
        for error in (OSError(errno.ENOMEM, "injected"), MemoryError(),
                      subprocess.SubprocessError()):
            with mock.patch.object(runner.subprocess, "Popen", side_effect=error):
                self.assertEqual((ops.visudo_check(), ops.systemctl("daemon-reload")), (126, 126))

    def test_boottime_is_the_kernel_boot_clock(self):
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        self.assertAlmostEqual(runner.PosixOps().boottime(), uptime, delta=3)

    @mock.patch.object(runner, "KILL_GRACE_SECONDS", 1)
    def test_runtime_limit_kills_the_whole_group_even_if_term_is_ignored(self):
        pidfile = self.root / "bg.pid"
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = f"trap '' TERM\nsleep 60 &\necho $! > {pidfile}\nwait"
        run = self.prepare(bodies, runtime=1)
        started = time.monotonic()
        self.assertEqual(run.cmd_next(), runner.EXIT_TIMEOUT)
        self.assertLess(time.monotonic() - started, 30)
        bg = int(pidfile.read_text())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            stat_line = run.ops.proc_stat(bg)
            if stat_line is None or stat_line[0] == "Z":
                break
            time.sleep(0.1)
        else:
            self.fail("background child survived the group kill")
        state = json.loads(Path(run.state_path).read_text())
        self.assertEqual(state["status"], "aborted_mid_card")
        self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))

    def test_card_output_goes_to_a_root_log_not_the_caller(self):
        bodies = {cid: f"echo out-{cid}; echo err-{cid} >&2" for cid in CARD_IDS}
        run = self.prepare(bodies)
        self.assertEqual(run.cmd_next(), runner.EXIT_OK)
        logs = list(Path(run.output_dir).iterdir())
        self.assertEqual(len(logs), 1)
        self.assertEqual(stat.S_IMODE(logs[0].stat().st_mode), 0o600)
        self.assertEqual(logs[0].read_text(), "out-S6-05\nerr-S6-05\n")

    def test_runner_survives_caller_signals_while_a_card_runs(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = f"sleep 2; touch {self.root}/finished"
        run = self.prepare(bodies)
        signums = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT, signal.SIGTSTP)
        saved = {sig: signal.getsignal(sig) for sig in signums}

        def send():
            time.sleep(0.8)
            for sig in signums:
                os.kill(os.getpid(), sig)
        import threading
        sender = threading.Thread(target=send)
        sender.start()
        try:
            rc = run.cmd_next()  # signal handlers can only be installed on the main thread
        finally:
            sender.join(30)
            for sig, handler in saved.items():
                signal.signal(sig, handler)
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertTrue((self.root / "finished").exists())
        self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    @mock.patch.object(runner, "KILL_GRACE_SECONDS", 1)
    def test_timer_stops_a_card_whose_runner_died_only_after_its_limit(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        run = self.prepare(bodies, runtime=2)
        script = self.root / "orphan.sh"
        script.write_text("(trap '' TERM; sleep 60) &\nsleep 60\n")
        log = f"{run.output_dir}/orphan.log"
        handle = run.ops.spawn_card(str(script), log)
        self.addCleanup(os.close, handle.log_fd)
        st = run.ops.proc_stat(handle.pid)
        state = json.loads(Path(run.state_path).read_text())
        state["in_flight"] = {"card_id": "S6-05", "child_pid": handle.pid, "child_pgid": handle.pid,
                              "child_starttime_ticks": st[2], "started_monotonic_s": time.monotonic(),
                              "max_runtime_seconds": 2, "recovery_card": "S6-05-rollback"}
        run.ops.write_state(run.state_path, runner.encode_state(state))
        started = time.monotonic()
        self.assertEqual(run.cmd_timer_expire(), runner.EXIT_OK)
        elapsed = time.monotonic() - started
        handle.wait(10)
        self.assertGreaterEqual(elapsed, 2 + runner.KILL_GRACE_SECONDS - 0.5)
        self.assertEqual([m for m in run.ops.group_members(handle.pid) if m[1] != "Z"], [])
        audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
        aborted = [r for r in audit if r.get("event") == "aborted_mid_card"][0]
        self.assertEqual((aborted["signal"], aborted["recovery_card"]), ("killed", "S6-05-rollback"))
        self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))

    def test_check_output_is_capped_and_bounded_in_time(self):
        ops = self.Ops()
        started = time.monotonic()
        rc, out = ops.run(["/usr/bin/bash", "-c", "head -c 3000000 /dev/zero; sleep 30"], timeout=20)
        self.assertEqual(rc, 125)
        self.assertEqual(len(out), runner.MAX_CHECK_OUTPUT + 1)
        rc, out = ops.run(["/usr/bin/bash", "-c", "echo partial; sleep 30"], timeout=1)
        self.assertEqual((rc, out), (124, b"partial\n"))
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(ops.run(["/usr/bin/bash", "-c", "echo ok; exit 3"], timeout=10), (3, b"ok\n"))

    def test_check_that_closes_stdout_still_meets_its_deadline(self):
        ops = self.Ops()
        started = time.monotonic()
        rc, out = ops.run(["/usr/bin/bash", "-c", "exec >/dev/null 2>&1; sleep 30"], timeout=1)
        self.assertEqual((rc, out), (124, b""))
        self.assertLess(time.monotonic() - started, 10)

    def test_card_output_directory_custody_is_checked(self):
        run = self.prepare({cid: "true" for cid in CARD_IDS})
        Path(run.output_dir).mkdir(mode=0o755)
        os.chmod(run.output_dir, 0o755)
        script = self.root / "card.sh"
        script.write_text("true\n")
        with self.assertRaises(runner.Refusal) as caught:
            run.ops.spawn_card(str(script), f"{run.output_dir}/x.log")
        self.assertEqual(caught.exception.reason, "output_dir_custody")
        os.rmdir(run.output_dir)
        os.symlink(self.root, run.output_dir)
        with self.assertRaises((runner.Refusal, OSError)):
            run.ops.spawn_card(str(script), f"{run.output_dir}/x.log")

    def make_private_dirs(self, path):
        """Create every missing directory below the test root as 0700."""
        missing = []
        path = Path(path)
        while not path.exists() and path != self.root:
            missing.append(path)
            path = path.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)

    def test_create_marker_tolerates_only_a_missing_state_directory(self):
        ops = self.Ops()
        state = Path(self.paths["state_dir"])
        marker = str(state / "expired")
        self.assertIs(ops.create_marker(marker), False)  # ENOENT on a parent of the state dir
        self.make_private_dirs(state.parent)
        self.assertIs(ops.create_marker(marker), False)  # ENOENT on the state dir itself
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        self.assertIs(ops.create_marker(marker), True)
        self.assertEqual(stat.S_IMODE(os.lstat(marker).st_mode), 0o600)
        self.assertIs(ops.create_marker(marker), True)  # idempotent
        shutil.rmtree(state)
        state.write_bytes(b"")  # a file in place of the state dir: ENOTDIR, not absence
        with self.assertRaises(NotADirectoryError):
            ops.create_marker(marker)
        state.unlink()
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        os.symlink(target, state)  # a symlinked state dir is never followed
        with self.assertRaises(OSError) as caught:
            ops.create_marker(marker)
        self.assertIn(caught.exception.errno, (errno.ELOOP, errno.ENOTDIR))
        self.assertFalse((target / "expired").exists())
        state.unlink()
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        os.symlink(target / "planted", marker)  # a planted marker symlink
        with self.assertRaises(OSError):
            ops.create_marker(marker)
        self.assertFalse((target / "planted").exists())
        os.unlink(marker)
        os.mkdir(marker)  # a directory in place of the marker
        with self.assertRaises(OSError):
            ops.create_marker(marker)
        os.rmdir(marker)
        os.chmod(state, 0o777)  # loose custody on the state dir
        with self.assertRaises(runner.Refusal):
            ops.create_marker(marker)

    def reset_root(self):
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)

    def run_quietly(self, action):
        written, original = [], runner.PosixOps.write_out

        def write_out(ops, data, seconds, stream="stdout"):
            if stream == "stderr":
                written.append(data)
                return None
            return original(ops, data, seconds, stream)
        with mock.patch.object(runner.PosixOps, "write_out", write_out):
            rc = action()
            runner.flush_notes(runner.PosixOps())
        return rc, b"".join(written).decode()

    def assert_artifacts_removed(self):
        for key in ("sudoers_path", "review_dir"):
            self.assertFalse(os.path.lexists(self.paths[key]), key)
        self.assertFalse(os.path.lexists(os.path.dirname(self.paths["runner_path"])))

    def assert_revoked_without_a_record(self, verb):
        """Nobody can tell whether a card runs, except after a reboot."""
        if verb == "boot_cleanup":
            return self.assert_artifacts_removed()
        self.assertFalse(self.grant_present())
        self.assertTrue(os.path.lexists(self.paths["runner_path"]), "needed to settle a card")

    def test_real_state_dir_replaced_by_a_file_still_revokes_and_reports_incomplete(self):
        for verb in ("boot_cleanup", "revoke", "timer_expire"):
            with self.subTest(verb=verb):
                self.reset_root()
                run = self.prepare({cid: "true" for cid in CARD_IDS})
                shutil.rmtree(self.paths["state_dir"])
                Path(self.paths["state_dir"]).write_bytes(b"")
                rc, written = self.run_quietly(getattr(run, f"cmd_{verb}"))
                self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_revoked_without_a_record(verb)
                self.assertIn("marker_failed error=ENOTDIR", written)
                self.assertIn("revoke_incomplete marker_error=ENOTDIR", written)
                self.assertIn("audit_failed", written)
                if verb != "boot_cleanup":
                    self.assertIn("lock_failed error=path_walk_failed", written)
                    self.assertIn("lock_error=path_walk_failed", written)

    def test_a_symlinked_state_dir_is_never_followed_by_a_revoke(self):
        for verb in ("boot_cleanup", "revoke", "timer_expire"):
            with self.subTest(verb=verb):
                self.reset_root()
                run = self.prepare({cid: "true" for cid in CARD_IDS})
                target = self.root / "elsewhere"
                os.rename(self.paths["state_dir"], target)
                (target / "exec").mkdir(mode=0o700)
                (target / "exec" / "keep.sh").write_bytes(b"true\n")
                state_before = (target / "state.json").read_bytes()
                os.symlink(target, self.paths["state_dir"])
                rc, written = self.run_quietly(getattr(run, f"cmd_{verb}"))
                self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_revoked_without_a_record(verb)
                self.assertTrue((target / "exec" / "keep.sh").exists(), "followed the symlink")
                self.assertFalse(os.path.lexists(target / "expired"))
                self.assertFalse(os.path.lexists(target / "audit.jsonl"))
                self.assertEqual((target / "state.json").read_bytes(), state_before)
                self.assertIn("revoke_incomplete", written)

    def plant_marker(self, marker, kind):
        """Something other than a genuine marker at `expired`."""
        if kind == "dir":
            os.mkdir(marker, 0o700)
        elif kind == "symlink":
            target = self.root / "marker-target"
            target.write_bytes(b"")
            os.chmod(target, 0o600)
            os.symlink(target, marker)
        elif kind == "loose_mode":
            Path(marker).write_bytes(b"")
            os.chmod(marker, 0o644)
        elif kind == "hardlink":
            Path(marker).write_bytes(b"")
            os.chmod(marker, 0o600)
            os.link(marker, self.root / "marker-second-link")
        elif kind == "fifo":
            os.mkfifo(marker, 0o600)
        else:
            raise AssertionError(kind)

    def test_only_a_genuine_marker_is_valid_and_any_entry_is_present(self):
        ops = self.Ops()
        state = Path(self.paths["state_dir"])
        marker = str(state / "expired")
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (True, False))
        self.make_private_dirs(state)
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (False, False))
        self.assertIs(ops.create_marker(marker), True)
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (True, True))
        os.unlink(marker)
        for kind in ("dir", "symlink", "loose_mode", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                self.plant_marker(marker, kind)
                self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)),
                                 (True, False))
                with self.assertRaises((OSError, runner.Refusal)):
                    ops.create_marker(marker)
                self.assertFalse(ops.marker_valid(marker), "create_marker accepted it")
                if kind == "dir":
                    os.rmdir(marker)
                else:
                    os.unlink(marker)
                if kind == "hardlink":
                    os.unlink(self.root / "marker-second-link")
        self.assertIs(ops.create_marker(marker), True)
        os.chmod(state, 0o750)  # a loose state directory never vouches for its marker
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (True, False))
        with self.assertRaises(runner.Refusal) as caught:
            ops.create_marker(marker)
        self.assertEqual(caught.exception.reason, "state_dir_custody")
        os.chmod(state, 0o700)
        self.assertTrue(ops.marker_valid(marker))
        target = self.root / "elsewhere"
        os.rename(state, target)  # a symlinked state directory holding a genuine marker
        os.symlink(target, state)
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (True, False))
        state.unlink()
        state.write_bytes(b"")  # a file in place of the state directory
        self.assertEqual((ops.marker_present(marker), ops.marker_valid(marker)), (True, False))

    def test_a_marker_created_under_a_tight_umask_is_still_valid(self):
        ops = self.Ops()
        state = Path(self.paths["state_dir"])
        self.make_private_dirs(state)
        old = os.umask(0o377)
        try:
            self.assertIs(ops.create_marker(str(state / "expired")), True)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.lstat(state / "expired").st_mode), 0o600)
        self.assertTrue(ops.marker_valid(str(state / "expired")))

    def test_an_invalid_marker_as_a_real_card_finishes_fails_it_closed(self):
        """An owner revoke lands while S6-05 runs and finds something other
        than a genuine marker at `expired`: it removes the drop-in and exits 76,
        and the finishing card sees an unexplained change (CHANGED, aborted,
        next_index 0, exit 71) instead of an excused `session2_grant_revoked`."""
        for kind, error in (("dir", "EISDIR"), ("symlink", "ELOOP"),
                            ("loose_mode", "marker_custody")):
            with self.subTest(kind=kind):
                self.reset_root()
                sudoers = self.paths["sudoers_path"]
                bodies = {cid: "true" for cid in CARD_IDS}
                bodies["S6-05"] = (f"for i in $(seq 300); do [ -e {sudoers} ] || exit 0; "
                                    "sleep 0.1; done")
                run = self.prepare(bodies)
                codes = []

                def revoke_mid_card(run=run, kind=kind, codes=codes):
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        try:
                            card = json.loads(Path(run.state_path).read_text())["in_flight"]
                            if card and card["child_pid"]:
                                break
                        except (OSError, ValueError):
                            pass
                        time.sleep(0.05)
                    self.plant_marker(run.marker_path, kind)
                    codes.append(run.cmd_revoke())  # `next` holds the lock: the pending path
                revoker = threading.Thread(target=revoke_mid_card)
                revoker.start()
                try:
                    rc = run.cmd_next()
                finally:
                    revoker.join(30)
                self.assertEqual(rc, runner.EXIT_CARD_FAILED)
                self.assertEqual(codes, [runner.EXIT_REVOKE_INCOMPLETE])
                self.assert_artifacts_removed()
                state = json.loads(Path(run.state_path).read_text())
                self.assertEqual((state["status"], state["next_index"]), ("aborted", 0))
                audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
                self.assertFalse([r for r in audit if r.get("event") == "completed"])
                pending = [r for r in audit if r.get("event") == "revoke_pending_inflight"][0]
                self.assertEqual((pending["marker_error"], pending["revocation"]),
                                 (error, "incomplete"))
                aborted = [r for r in audit if r.get("event") == "aborted"][0]
                self.assertEqual((aborted["card_id"], aborted["exit_code"],
                                  aborted["sudoers_d_status"]), ("S6-05", 0, "CHANGED"))
                self.assertEqual((audit[-1]["event"], audit[-1]["revocation"]),
                                 ("revoked_after_aborted", "incomplete"))

    def test_real_stale_card_persistence_failures_never_bypass_the_cleanup(self):
        """A stale in-flight card, a failed marker (a directory at `expired`)
        and a failed audit append (a directory at audit.jsonl) or state write."""
        for fault, error in (("audit", "audit:EISDIR"), ("state_write", "state_write:EIO")):
            for verb, code in (("revoke", runner.EXIT_REVOKE_INCOMPLETE),
                               ("timer_expire", runner.EXIT_REVOKE_INCOMPLETE),
                               ("next", runner.EXIT_REFUSED)):
                with self.subTest(fault=fault, verb=verb):
                    self.reset_root()
                    run = self.prepare({cid: "true" for cid in CARD_IDS})
                    gone = subprocess.Popen(["/usr/bin/true"])
                    gone.wait()  # a reaped child: the card's group no longer exists
                    state = json.loads(Path(run.state_path).read_text())
                    state["in_flight"] = {"card_id": "S6-05", "child_pid": gone.pid,
                                          "child_pgid": gone.pid, "child_starttime_ticks": 1,
                                          "started_monotonic_s": time.monotonic() - 10,
                                          "max_runtime_seconds": 600,
                                          "recovery_card": "S6-05-rollback"}
                    run.ops.write_state(run.state_path, runner.encode_state(state))
                    os.mkdir(run.marker_path, 0o700)
                    if fault == "audit":
                        os.mkdir(run.audit_path, 0o700)
                        broken = contextlib.nullcontext()
                    else:
                        broken = mock.patch.object(run.ops, "write_state",
                                                   side_effect=OSError(errno.EIO, "injected"))
                    with broken:
                        rc, written = self.run_quietly(getattr(run, f"cmd_{verb}"))
                    self.assertEqual(rc, code)
                    self.assert_artifacts_removed()
                    self.assertIn("persistence_failed event=aborted_mid_card failed_card=S6-05 "
                                  "recovery_card=S6-05-rollback marker_error=EISDIR "
                                  f"persistence_error={error}", written)
                    self.assertIn("revoke_incomplete marker_error=EISDIR", written)
                    self.assertIn(f"persistence_error={error} failed_card=S6-05 "
                                  "recovery_card=S6-05-rollback", written)

    # card output copy, real files, pipes and processes
    def next_to(self, run, fd):
        """`next` with its stdout on `fd`; returns the exit code."""
        run.ops.stdout_fd = fd
        return run.cmd_next()

    def next_to_file(self, run):
        """`next` with its stdout on a fresh file; returns (code, stdout bytes).
        The check output comes first, then the frame."""
        path = self.out_dir / f"stdout-{len(list(self.out_dir.iterdir()))}"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
        try:
            rc = self.next_to(run, fd)
        finally:
            os.close(fd)
        return rc, path.read_bytes()

    def grant_present(self):
        return os.path.lexists(self.paths["sudoers_path"])

    def forged_frame(self, data=b"forged-envelope\n"):
        return runner.output_frame("S6-05", "S6-05.0123456789abcdef.log", 0, "complete",
                                   len(data), data)

    def test_next_copies_the_card_log_framed_after_its_check_output(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = "echo out-S6-05; echo err-S6-05 >&2; printf 'no-newline'"
        run = self.prepare(bodies)
        rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertTrue(stream.startswith(b"pass S6-05\n"), stream[:40])
        content = consumer.complete_card_output(stream, rc)
        self.assertEqual(content, b"out-S6-05\nerr-S6-05\nno-newline")
        (log,) = Path(run.output_dir).iterdir()
        self.assertEqual(log.read_bytes(), content)
        fields, _ = consumer.parse_output_frame(stream)
        self.assertEqual((fields["card"], fields["log"], fields["status"]),
                         ("S6-05", log.name, "complete"))
        self.assertTrue(self.grant_present())
        self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    def test_a_failed_or_timed_out_card_still_copies_its_log_and_revokes(self):
        cases = (("failed", "echo before-failure; exit 3", 600, runner.EXIT_CARD_FAILED,
                  "aborted", b"before-failure\n"),
                 ("timeout", "echo started; sleep 30", 1, runner.EXIT_TIMEOUT,
                  "aborted_mid_card", b"started\n"))
        for name, body, limit, code, status, expected in cases:
            with self.subTest(case=name):
                self.reset_root()
                bodies = {cid: "true" for cid in CARD_IDS}
                bodies["S6-05"] = body
                run = self.prepare(bodies, runtime=limit)
                rc, stream = self.next_to_file(run)
                self.assertEqual(rc, code)
                fields, content = consumer.parse_output_frame(stream)
                self.assertEqual((fields["status"], fields["result"], content),
                                 ("complete", str(code), expected))
                with self.assertRaisesRegex(ValueError, f"exit_status_{code}"):
                    consumer.complete_card_output(stream, rc)  # never a hand-off value
                self.assertFalse(self.grant_present())
                self.assert_artifacts_removed()
                state = json.loads(Path(run.state_path).read_text())
                self.assertEqual((state["status"], state["next_index"]), (status, 0))

    def test_exactly_the_cap_is_complete_and_one_byte_more_never_is(self):
        cap = runner.MAX_CARD_OUTPUT
        for size in (cap, cap + 1):
            with self.subTest(size=size):
                self.reset_root()
                bodies = {cid: "true" for cid in CARD_IDS}
                bodies["S6-05"] = f"head -c {size} /dev/zero | tr '\\0' 'a'"
                run = self.prepare(bodies)
                rc, stream = self.next_to_file(run)
                self.assertEqual(rc, runner.EXIT_OK)
                fields, content = consumer.parse_output_frame(stream)
                self.assertEqual(fields["log_bytes"], str(size))
                if size == cap:
                    self.assertEqual(consumer.complete_card_output(stream, rc), b"a" * cap)
                else:  # one line longer than the cap: no whole line fits in the tail
                    self.assertEqual((fields["status"], fields["copied"], fields["sha256"],
                                      content), ("truncated_tail", "0", "-", b""))
                    self.assertNotIn(b"aaaa", stream)
                    with self.assertRaisesRegex(ValueError, "status_truncated_tail"):
                        consumer.complete_card_output(stream, rc)
                self.assertTrue(self.grant_present())
                self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    def test_an_over_long_failing_log_copies_the_tail_with_its_refusal(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = "seq -f 'extent %07g' 1 90000; echo 'refuse extent_count'; exit 8"
        run = self.prepare(bodies)
        rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_CARD_FAILED)
        (log,) = Path(run.output_dir).iterdir()
        full = log.read_bytes()
        self.assertGreater(len(full), runner.MAX_CARD_OUTPUT)
        fields, content = consumer.parse_output_frame(stream)
        self.assertEqual((fields["status"], fields["log_bytes"], fields["result"]),
                         ("truncated_tail", str(len(full)), str(rc)))
        self.assertTrue(content.endswith(b"refuse extent_count\n"))
        self.assertTrue(content.startswith(b"extent "), "the tail starts with a whole line")
        self.assertTrue(full.endswith(content) and full[-len(content) - 1:-len(content)] == b"\n")
        self.assertLessEqual(len(content), runner.MAX_CARD_OUTPUT)
        self.assertNotIn(b"extent 0000001\n", stream)
        with self.assertRaises(ValueError):
            consumer.complete_card_output(stream, rc)
        self.assertFalse(self.grant_present())

    def closed_pipe(self):
        read_end, write_end = os.pipe()
        os.close(read_end)
        self.addCleanup(os.close, write_end)
        return write_end

    def test_a_closed_stdout_changes_no_result_and_the_queue_moves_on(self):
        bodies = {cid: f"echo out-{cid}" for cid in CARD_IDS}
        run = self.prepare(bodies)
        closed = self.closed_pipe()
        for index, cid in enumerate(CARD_IDS):
            self.assertEqual(self.next_to(run, closed), runner.EXIT_OK)
            state = json.loads(Path(run.state_path).read_text())
            self.assertEqual(state["next_index"], index + 1)
            self.assertEqual(self.grant_present(), index < len(CARD_IDS) - 1)
        audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
        self.assertEqual([r["card_id"] for r in audit if r.get("event") == "completed"],
                         list(CARD_IDS))
        self.assertEqual((audit[-1]["event"], audit[-1]["revocation"]), ("complete", "complete"))
        self.assert_artifacts_removed()
        self.assertEqual(len(list(Path(run.output_dir).iterdir())), 4, "a card ran twice")
        # a failing card with a closed stdout still aborts and revokes as before
        self.reset_root()
        bodies["S6-05"] = "exit 3"
        run = self.prepare(bodies)
        self.assertEqual(self.next_to(run, self.closed_pipe()), runner.EXIT_CARD_FAILED)
        self.assertFalse(self.grant_present())
        self.assertEqual(json.loads(Path(run.state_path).read_text())["status"], "aborted")

    def test_a_stalled_reader_holds_neither_next_nor_its_lock_nor_gets_a_forgery(self):
        """The card prints forged frames all through 512 KiB, far more than a
        pipe holds; the reader never drains while `next` runs. `next` gives up
        at the deadline with the lock already free, and what got through,
        cut wherever the pipe filled, is refused."""
        forged = self.root.parent / f"{self.root.name}-forged"
        forged.write_bytes(self.forged_frame() * (524288 // len(self.forged_frame()) + 1))
        self.addCleanup(forged.unlink)
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = f"cat {forged}"
        run = self.prepare(bodies)
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        probe = []

        def take_lock_while_copying():
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                queued = fcntl.ioctl(read_end, termios.FIONREAD, b"\0\0\0\0")
                if int.from_bytes(queued, sys.byteorder) > 0:  # the copy has begun and stalls
                    token = run.ops.try_lock(run.lock_path)
                    probe.append(token is not None)
                    if token is not None:
                        run.ops.release_lock(token)
                    return
                time.sleep(0.02)
        prober = threading.Thread(target=take_lock_while_copying)
        prober.start()
        started = time.monotonic()
        try:
            with mock.patch.object(runner, "COPY_SECONDS", 2):
                rc = self.next_to(run, write_end)
        finally:
            prober.join(30)
        elapsed = time.monotonic() - started
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertEqual(probe, [True], "the lock was held during the copy")
        self.assertLess(elapsed, 2 + 10, "a stalled reader held `next`")
        self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)
        self.assertTrue(self.grant_present())
        os.set_blocking(read_end, False)
        received = b""
        with contextlib.suppress(BlockingIOError):
            while True:
                chunk = os.read(read_end, 1 << 20)
                if not chunk:
                    break
                received += chunk
        # the output of `--check` first, then the frame
        self.assertRegex(received, rb"\A(pass [^\n]*\n)+" + runner.FRAME_BEGIN + b" ")
        self.assertIn(b"\n\\session2-output-end card=S6-05", received)  # forged, but stuffed
        for cut in range(len(received) - 4096, len(received) + 1):
            with self.assertRaises(ValueError, msg=f"cut at {cut}"):
                consumer.complete_card_output(received[:cut], rc)

    def full_pipe(self):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        os.set_blocking(write_end, False)
        for size in (65536, 1):
            with contextlib.suppress(BlockingIOError):
                while True:
                    os.write(write_end, b"x" * size)
        os.set_blocking(write_end, True)
        return write_end

    def test_a_full_pipe_never_delays_a_revocation_or_keeps_the_lock(self):
        """stdout and stderr are full pipes nobody reads. When the first write
        starts, the drop-in is gone and the lock is free, on every verb."""
        for verb, code in (("next", runner.EXIT_REFUSED), ("revoke", runner.EXIT_REVOKE_INCOMPLETE),
                           ("timer_expire", runner.EXIT_REVOKE_INCOMPLETE),
                           ("boot_cleanup", runner.EXIT_REVOKE_INCOMPLETE)):
            with self.subTest(verb=verb):
                self.reset_root()
                run = self.prepare({cid: "true" for cid in CARD_IDS},
                                   checks={"S6-05": "echo 'refuse x'"})
                if verb != "next":
                    Path(run.marker_path).mkdir()  # every verb has something to report
                run.ops.stdout_fd = run.ops.stderr_fd = self.full_pipe()
                seen, original = [], run.ops.write_out

                def write_out(data, seconds, stream="stdout"):
                    token = run.ops.try_lock(run.lock_path)
                    seen.append((token is not None, self.grant_present()))
                    if token is not None:
                        run.ops.release_lock(token)
                    return original(data, seconds, stream)
                run.ops.write_out = write_out
                started = time.monotonic()
                with mock.patch.object(runner, "COPY_SECONDS", 1), \
                        mock.patch.object(runner, "NOTE_SECONDS", 1):
                    self.assertEqual(getattr(run, f"cmd_{verb}")(), code)
                self.assertLess(time.monotonic() - started, 20)
                self.assertTrue(seen)
                self.assertEqual(set(seen), {(True, False)})

    def test_a_tool_never_writes_to_the_caller_itself(self):
        """`systemctl disable` says on stderr what it removed. With the caller's full
        pipe as its stderr it hung under the lock (found by root_test.py)."""
        run = self.prepare({cid: "true" for cid in CARD_IDS})
        runner._unsaid.clear()
        saved = os.dup(2)
        os.dup2(self.full_pipe(), 2)
        try:
            got = run.ops.run([runner.BASH, "-c", "head -c 300000 /dev/zero >&2; echo ok"], timeout=20)
        finally:
            os.dup2(saved, 2)
            os.close(saved)
        self.assertEqual(got, (0, b"ok\n"))
        self.assertEqual(runner._unsaid, [("stderr", bytes(4096) + b"\n")])
        runner._unsaid.clear()

    def test_a_failed_card_is_seen_although_the_caller_ignores_sigchld(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = "exit 3"
        run = self.prepare(bodies)
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            self.assertEqual(run.cmd_next(), runner.EXIT_CARD_FAILED)
        finally:
            signal.signal(signal.SIGCHLD, old)
        self.assertFalse(self.grant_present())

    def test_a_card_whose_runner_died_before_recording_its_pid_is_found(self):
        run = self.prepare({cid: "true" for cid in CARD_IDS}, runtime=2)
        script = self.root / "orphan.sh"
        script.write_text("sleep 60\n")
        handle = run.ops.spawn_card(str(script), f"{run.output_dir}/orphan.log")
        self.addCleanup(os.close, handle.log_fd)
        deadline = time.monotonic() + 10
        while run.ops.find_card(str(script)) is None and time.monotonic() < deadline:
            time.sleep(0.02)  # until the exec
        state = json.loads(Path(run.state_path).read_text())
        state["in_flight"] = {"card_id": "S6-05", "child_pid": None, "child_pgid": None,
                              "child_starttime_ticks": None, "exec_copy": str(script),
                              "started_monotonic_s": time.monotonic(),
                              "max_runtime_seconds": 2, "recovery_card": "S6-05-rollback"}
        run.ops.write_state(run.state_path, runner.encode_state(state))
        self.assertEqual(run.cmd_next(), runner.EXIT_REFUSED)
        self.assertNotEqual(handle.wait(10), 0)
        self.assertFalse(self.grant_present())
        self.assertIsNone(run.ops.find_card(str(script)))

    def test_only_a_live_root_bash_is_the_card(self):
        """root_test.py has the decoy of another login; here every process is `root`."""
        ops, script = self.Ops(), self.root / "card.sh"
        script.write_text("sleep 60\n:\n")
        argv = [runner.BASH, str(script)]

        def start(**kwargs):
            proc = subprocess.Popen(argv, start_new_session=True, **kwargs)
            self.addCleanup(proc.wait)
            self.addCleanup(proc.kill)
            return proc

        def shows(pid):
            until = time.monotonic() + 10
            while Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:2] != \
                    [arg.encode() for arg in argv]:
                self.assertLess(time.monotonic(), until)
                time.sleep(0.01)
        # another program with the arguments of the card, and the lower PID
        decoy = subprocess.Popen([*argv, "-f"], executable=shutil.which("tail"),
                                 start_new_session=True, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        self.addCleanup(decoy.wait)
        self.addCleanup(decoy.kill)
        shows(decoy.pid)
        self.assertIsNone(ops.find_card(str(script)))
        card = start()
        shows(card.pid)
        found = (card.pid, ops.proc_stat(card.pid)[2])
        self.assertEqual(ops.find_card(str(script)), found)
        with mock.patch.object(ops, "trusted", {os.getuid() + 1}):
            self.assertIsNone(ops.find_card(str(script)), "not root")
        with mock.patch.object(ops, "trusted_gids", {os.getgid() + 1}):
            self.assertIsNone(ops.find_card(str(script)), "not the group of root")
        # a process that ends during the look is not the card, one that cannot be read may be
        with mock.patch.object(runner.os, "listdir", return_value=["4194999", str(card.pid)]):
            self.assertEqual(ops.find_card(str(script)), found)
        for code, raises in ((errno.ESRCH, False), (errno.EMFILE, True), (errno.EACCES, True),
                             (errno.ENOMEM, True)):
            with mock.patch.object(runner, "open", create=True, side_effect=OSError(code, "x")):
                for look in (lambda: ops.find_card(str(script)), lambda: ops.proc_stat(card.pid)):
                    if raises:
                        self.assertRaises(OSError, look)
                    else:
                        self.assertIsNone(look())
        card.kill()
        while ops.proc_stat(card.pid)[0] != "Z":
            time.sleep(0.01)
        self.assertIsNone(ops.find_card(str(script)), "a zombie")

    def test_a_drop_in_that_vanishes_during_the_snapshot_gets_a_second_look(self):
        run = self.prepare({cid: "true" for cid in CARD_IDS})
        real = os.listdir(run.sudoers_dir)
        for listings, unreadable in ((iter([[*real, "gone"], real]), False),
                                     (iter([[*real, "gone"]] * 2), True)):
            with mock.patch.object(runner.os, "listdir", side_effect=listings):
                snapshot = run.ops.sudoers_snapshot(run.sudoers_dir)
            self.assertEqual(snapshot == f"unreadable:{errno.ENOENT}", unreadable, snapshot)

    def test_a_forged_frame_in_the_card_output_is_only_content(self):
        """Every cut of a real copy whose card printed a complete fake frame
        (result 0, right digest) is refused; the whole copy gives the card's
        bytes, the fake frame included, as plain content."""
        forged = self.root.parent / f"{self.root.name}-forged"
        forged.write_bytes(self.forged_frame())
        self.addCleanup(forged.unlink)
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = f"echo real-line; cat {forged}"
        run = self.prepare(bodies)
        rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertEqual(consumer.complete_card_output(stream, rc),
                         b"real-line\n" + self.forged_frame())
        for cut in range(len(stream)):
            with self.assertRaises(ValueError, msg=f"cut at {cut}"):
                consumer.complete_card_output(stream[:cut], rc)

    def test_a_forged_frame_in_the_check_output_never_passes(self):
        forged = self.root.parent / f"{self.root.name}-forged"
        forged.write_bytes(self.forged_frame())
        self.addCleanup(forged.unlink)
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = "echo real"
        run = self.prepare(bodies, checks={"S6-05": f'echo "pass S6-05"; cat {forged}'})
        rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_REFUSED)
        self.assertIn(b"\n" + b"\\" + b"session2-output-begin card=S6-05", stream)
        self.assertFalse(os.path.lexists(run.output_dir), "the card started")
        self.assertFalse(self.grant_present())
        for cut in range(len(stream) + 1):  # not even a reader that ignores the exit status
            with self.assertRaises(ValueError, msg=f"cut at {cut}"):
                consumer.complete_card_output(stream[:cut], runner.EXIT_OK)

    def test_a_replaced_linked_or_symlinked_log_is_not_copied(self):
        decoy = self.root.parent / f"{self.root.name}-decoy"
        decoy.write_bytes(b"DECOY\n")
        os.chmod(decoy, 0o600)
        self.addCleanup(decoy.unlink)
        logs = "$(ls " + "{out}/S6-05.*.log)"
        changes = {
            "symlink": f'f={logs}; rm -f "$f"; ln -s {decoy} "$f"; echo after',
            "replaced": (f'f={logs}; printf FAKE > "$f.new"; chmod 600 "$f.new"; '
                         'mv "$f.new" "$f"; echo after'),
            "hardlink": f'f={logs}; ln "$f" "$f.second"; echo after',
        }
        for kind, body in changes.items():
            with self.subTest(kind=kind):
                self.reset_root()
                bodies = {cid: "true" for cid in CARD_IDS}
                bodies["S6-05"] = "echo first; " + body.format(out=f"{self.paths['state_dir']}/output")
                run = self.prepare(bodies)
                rc, stream = self.next_to_file(run)
                self.assertEqual(rc, runner.EXIT_OK, "the card result is not the copy's")
                fields, content = consumer.parse_output_frame(stream)
                self.assertEqual((fields["status"], fields["copied"], content), ("custody", "0", b""))
                for text in (b"DECOY", b"FAKE", b"first", b"after"):
                    self.assertNotIn(text, stream)
                self.assertTrue(self.grant_present())
                self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    def test_a_moved_log_is_still_read_from_the_file_next_created(self):
        """The name is never looked up again: after the card moves its log
        and plants another file at the name, the copy is the card's own bytes."""
        out = f"{self.paths['state_dir']}/output"
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = (f'echo first; f=$(ls {out}/S6-05.*.log); mv "$f" "$f.moved"; '
                           'printf FAKE > "$f"; chmod 600 "$f"; echo after')
        run = self.prepare(bodies)
        rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_OK)
        self.assertEqual(consumer.complete_card_output(stream, rc), b"first\nafter\n")
        self.assertNotIn(b"FAKE", stream)

    def test_a_log_that_changes_or_cannot_be_read_while_copied_copies_nothing(self):
        real_pread = os.pread
        for kind in ("changed", "unreadable"):
            with self.subTest(kind=kind):
                self.reset_root()
                bodies = {cid: "true" for cid in CARD_IDS}
                bodies["S6-05"] = "echo private-line"
                run = self.prepare(bodies)

                def pread(fd, size, offset, kind=kind, run=run):
                    if kind == "unreadable":
                        raise OSError(errno.EIO, "injected")
                    (log,) = Path(run.output_dir).iterdir()  # a writer outside the group
                    with open(log, "ab") as handle:
                        handle.write(b"late write\n")
                    return real_pread(fd, size, offset)
                with mock.patch.object(runner.os, "pread", side_effect=pread):
                    rc, stream = self.next_to_file(run)
                self.assertEqual(rc, runner.EXIT_OK)
                fields, content = consumer.parse_output_frame(stream)
                self.assertEqual((fields["status"], fields["copied"], content), (kind, "0", b""))
                self.assertNotIn(b"private-line", stream)
                self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    def test_a_surviving_child_in_the_card_group_withholds_the_log_unread(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = "sleep 2 & echo started"  # same process group, still alive
        run = self.prepare(bodies)
        with mock.patch.object(runner.os, "pread", wraps=os.pread) as pread:
            rc, stream = self.next_to_file(run)
        self.assertEqual(rc, runner.EXIT_OK)
        pread.assert_not_called()
        fields, content = consumer.parse_output_frame(stream)
        self.assertEqual((fields["status"], fields["copied"], content), ("writers_live", "0", b""))
        self.assertNotIn(b"started", stream)
        self.assertEqual(json.loads(Path(run.state_path).read_text())["next_index"], 1)

    def test_each_next_copies_only_the_log_of_the_card_it_ran(self):
        bodies = {cid: f"echo out-{cid}; ls {self.paths['state_dir']}/output | wc -l"
                  for cid in CARD_IDS}
        run = self.prepare(bodies)
        for index, cid in enumerate(CARD_IDS):
            rc, stream = self.next_to_file(run)
            self.assertEqual(rc, runner.EXIT_OK)
            self.assertEqual(consumer.complete_card_output(stream, rc),
                             f"out-{cid}\n{index + 1}\n".encode())
            for other in CARD_IDS:
                if other != cid:
                    self.assertNotIn(f"out-{other}".encode(), stream)
        self.assertFalse(self.grant_present())

    def test_a_near_cap_copy_reaches_the_reader_soon_after_the_card_exits(self):
        """What the copy adds to a short-lived hand-off value (for example a
        sign-readback envelope valid for 55 s) after the card has exited, with
        a log just under 1 MiB."""
        bodies = {cid: "true" for cid in CARD_IDS}
        bodies["S6-05"] = ("head -c 1040000 /dev/zero | tr '\\0' 'c'; echo; "
                           'echo "$EPOCHREALTIME"')  # the card's last act: its exit time
        run = self.prepare(bodies)
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        arrived, received = [], []

        def reader():
            data = b""
            while True:
                chunk = os.read(read_end, 65536)
                if not chunk:
                    break
                data += chunk
                if data.endswith(b"\n") and (b"\n" + runner.FRAME_END) in data[-400:]:
                    arrived.append(time.time())
            received.append(data)
        thread = threading.Thread(target=reader)
        thread.start()
        try:
            rc = self.next_to(run, write_end)
        finally:
            os.close(write_end)
            thread.join(30)
        self.assertEqual(rc, runner.EXIT_OK)
        content = consumer.complete_card_output(received[0], rc)
        self.assertGreater(len(content), 1040000)
        exited = float(content.rstrip(b"\n").rsplit(b"\n", 1)[1].decode().replace(",", "."))
        delay = arrived[-1] - exited
        sys.stderr.write(f"\ncard exit to complete {len(content)}-byte copy at the reader: "
                         f"{delay:.3f} s\n")
        self.assertLess(delay, 2.0)

    def test_the_readme_script_runs_under_set_e(self):
        here = Path(__file__).resolve().parent
        readme = (here / "README.md").read_text(encoding="utf-8")
        script = readme.split("```sh\nset -eu\n", 1)[1].split("```", 1)[0]
        command = "sudo -n -- /usr/local/libexec/arxcovo-session2/session2-runner next"
        self.assertEqual(script.count(command), 1)
        stub = self.out_dir / "stub.sh"
        stub.write_text('cat "$STUB_STREAM"; exit "$STUB_RC"\n')
        good = runner.output_frame("S6-12", "S6-12.0123456789abcdef.log", 0, "complete", 9,
                                   b"envelope\n")
        cases = ((good, 0, True), (good, 71, False),
                 (runner.output_frame("S6-12", "x.log", 71, "complete", 9, b"envelope\n"), 71,
                  False), (good[:-3], 0, False), (b"", 0, False))
        for index, (stream, status, usable) in enumerate(cases):
            with self.subTest(index=index, status=status):
                tmpdir = self.out_dir / f"run-{index}"
                tmpdir.mkdir(mode=0o700)
                (self.out_dir / f"stream-{index}").write_bytes(stream)
                body = ("set -eu\n" + script.replace(command, f"/usr/bin/bash {stub}")
                        + 'printf reached > "$d/reached"\n')
                proc = subprocess.run(
                    ["/usr/bin/bash", "-c", body], cwd=here.parents[1], capture_output=True,
                    timeout=60, env={"PATH": "/usr/bin:/bin", "TMPDIR": str(tmpdir),
                                     "STUB_STREAM": str(self.out_dir / f"stream-{index}"),
                                     "STUB_RC": str(status)})
                (made,) = tmpdir.iterdir()
                files = {p.name: p.read_bytes() for p in made.iterdir()}
                if usable:
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(files["card.out"], b"envelope\n")
                    self.assertIn("reached", files)
                else:
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertNotIn("card.out", files, "a usable output file was left")
                    self.assertNotIn("reached", files, "the script went on after a refusal")

    def test_proc_stat_reads_this_process(self):
        st = runner.PosixOps().proc_stat(os.getpid())
        self.assertEqual(st[1], os.getpgrp())
        self.assertGreater(st[2], 0)


if __name__ == "__main__":
    unittest.main()
