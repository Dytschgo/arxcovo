"""Session 2 runner state machine tests.

Fake host operations exercise every transition on any OS. On Linux the real
PosixOps run unprivileged against a temporary tree with real bash, process
groups and signals (systemctl and visudo are stubbed).
"""

import contextlib
import errno
import hashlib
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

import build_runner
import plan_schema as schema
import session2_runner as runner
from test_plan_schema import CARD_IDS, NOW, BOOT_ID, encode, issue, make_plan, nonce, review_bytes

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

    def _under_state_dir(self, path):
        return self.state_dir is not None and path.startswith(self.state_dir + "/")

    def _walk(self, path):
        if self.state_dir_fault is not None and self._under_state_dir(path):
            raise runner.Refusal(runner.EXIT_REFUSED, "path_walk_failed")

    def now(self):
        return int(NOW + (self.mono - 100.0))

    def monotonic(self):
        return self.mono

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
        self.spawned.append(card)
        return handle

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
        if handle and (sig == KILL or not handle.ignore_term):
            handle.killed = sig
        for worker in handle.workers if handle else ():
            if sig == KILL:
                worker.killed = True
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
        self.assertEqual((state["status"], state["next_index"]), ("revoked", 3))
        self.assertEqual(state["used_nonces"], [nonce(1), nonce(2), nonce(3)])
        completed = [r for r in self.audit() if r.get("event") == "completed"]
        self.assertEqual([r["card_id"] for r in completed], list(CARD_IDS))
        for record in completed:
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["sudoers_d_status"], "unchanged")
            for key in ("review_sha256", "issued_sha256", "nonce", "started_utc", "finished_utc"):
                self.assertIn(key, record)
        self.assertTrue(self.ops.lines[self.runner.plan.cards_log_path])
        self.assertEqual(self.ops.shielded, 3)
        self.assertEqual(len(self.ops.logs), 3)
        for log, record in zip(self.ops.logs, completed):
            self.assertTrue(log.startswith(self.runner.output_dir + "/" + record["card_id"] + "."))
            self.assertEqual(record["output_log"], log)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(len(self.ops.spawned), 3)

    def test_in_flight_is_recorded_before_waiting(self):
        seen = []
        self.ops.behaviors["S6-05"] = {"on_poll": lambda h: seen.append(self.state()["in_flight"])}
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        inflight = seen[0]
        self.assertEqual(inflight["card_id"], "S6-05")
        self.assertEqual(inflight["child_pgid"], inflight["child_pid"])
        self.assertEqual(inflight["child_starttime_ticks"], 1000 + inflight["child_pid"])
        self.assertEqual(inflight["recovery_card"], "S6-10-stop-recovery")
        self.assertIsNone(self.state()["in_flight"])

    def assert_aborted(self, code, status="aborted", spawned=()):
        self.assertEqual(self.runner.cmd_next(), code)
        self.assertEqual(self.ops.spawned, list(spawned))
        self.assertEqual(self.state()["status"], status)
        self.assertIsNone(self.state()["in_flight"])
        self.assert_revoked(f"revoked_after_{status}")
        failed = [r for r in self.audit() if r.get("event") == status][0]
        self.assertEqual(failed["recovery_card"], "S6-10-stop-recovery")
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
        self.assert_refused_at_start("start_deadline_passed")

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
                                                         "recovery_card": "S6-10-stop-recovery"}),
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
        err = mock.MagicMock()
        with mock.patch.object(runner.sys, "stderr", new=err):
            for action in (self.runner.cmd_boot_cleanup, self.runner.cmd_timer_expire,
                           self.runner.cmd_revoke):
                self.ops.paths.add(self.runner.plan.sudoers_path)
                self.assertEqual(action(), runner.EXIT_REVOKE_INCOMPLETE)
                self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
            self.ops.paths.add(schema.PRODUCTION_PATHS["sudoers_path"])
            self.assertEqual(runner.fail_closed(self.ops), "EIO")
            self.assertNotIn(schema.PRODUCTION_PATHS["sudoers_path"], self.ops.paths)
        written = "".join(call.args[0] for call in err.write.call_args_list)
        self.assertIn("revoke_incomplete marker_error=EIO", written)
        self.assertIn("audit_failed event=fail_closed marker_error=EIO", written)

    def test_missing_state_directory_still_revokes_cleanly(self):
        verbs = (("boot_cleanup", "revoked_on_reboot"), ("timer_expire", "revoked_by_timer"),
                 ("revoke", "revoked_by_owner"))
        for verb, event in verbs:
            with self.subTest(verb=verb):
                self.setUp()
                self.ops.state_dir_absent = True
                self.assertEqual(getattr(self.runner, f"cmd_{verb}")(), runner.EXIT_OK)
                self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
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
        err = mock.MagicMock()
        with mock.patch.object(runner.sys, "stderr", new=err):
            rc = action()
        return rc, "".join(call.args[0] for call in err.write.call_args_list)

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
                self.assertFalse(self.artifacts & self.ops.paths, "artifacts left behind")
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
                                  "recovery_card=S6-14-restore-timer-prestage marker_error=EIO "
                                  f"persistence_error={error}", written)
                    self.assertIn("revoke_incomplete marker_error=EIO", written)
                    if fault == "audit":
                        self.assertIn(f"audit_failed event={event} marker_error=EIO "
                                      f"revocation=incomplete persistence_error={error} "
                                      "failed_card=S6-07 "
                                      "recovery_card=S6-14-restore-timer-prestage", written)
                    else:
                        last = self.audit()[-1]
                        self.assertEqual(
                            (last["event"], last["revocation"], last["marker_error"],
                             last["persistence_error"], last["failed_card"],
                             last["recovery_card"]),
                            (event, "incomplete", "EIO", error, "S6-07",
                             "S6-14-restore-timer-prestage"))
                        self.assertIn(self.runner.state_path, last["leftovers"])

    def test_a_failed_state_write_while_aborting_still_revokes(self):
        self.ops.check = (0, b"refuse b\n")
        self.inject_persistence_fault("state_write")
        rc, written = self.capture(self.runner.cmd_next)
        self.assertEqual(rc, runner.EXIT_REFUSED)
        self.assertNotIn(self.runner.plan.sudoers_path, self.ops.paths)
        self.assertFalse(self.artifacts & self.ops.paths)
        self.assertIn("persistence_failed event=aborted failed_card=S6-05 "
                      "recovery_card=S6-10-stop-recovery", written)
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["revocation"], last["persistence_error"]),
                         ("revoked_after_aborted", "incomplete", "state_write:EIO"))

    def test_an_unrecorded_in_flight_card_is_supervised_then_failed_closed(self):
        self.inject_persistence_fault("state_write")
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
        self.assert_refused_at_start("start_deadline_passed")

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
                         ("S6-07", "S6-14-restore-timer-prestage", "next"))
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
                         ("S6-07", "S6-14-restore-timer-prestage"))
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
        state["in_flight"] = {"card_id": "S6-05", "recovery_card": "S6-10-stop-recovery"}
        self.ops.state_bytes = runner.encode_state(state)
        self.assert_aborted(runner.EXIT_REFUSED, "aborted_mid_card")

    def test_nonce_reuse_across_cards_aborts(self):
        plan = self.runner.plan
        review = review_bytes("S6-07")
        self.ops.owner_files[f"{plan.issued_dir}/S6-07-issued.sh"] = issue(review, nonce(1))
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_OK)
        self.assertEqual(self.runner.cmd_next(), runner.EXIT_REFUSED)
        self.assertEqual(self.ops.spawned, ["S6-05"])
        self.assertEqual(self.state()["status"], "aborted")

    def test_state_is_bound_to_the_plan(self):
        state = runner.initial_state("0" * 64, GRANT_SHA)
        with self.assertRaises(runner.Refusal):
            runner.decode_state(runner.encode_state(state), self.runner.plan, self.runner.plan_sha256)
        state = runner.initial_state(self.runner.plan_sha256, GRANT_SHA)
        for mutate in (lambda s: s.update(extra=1), lambda s: s.update(next_index=4),
                       lambda s: s.update(status="paused"), lambda s: s.update(expired=0),
                       lambda s: s.update(grant_sha256="A7" * 32), lambda s: s.update(grant_sha256="")):
            bad = dict(state)
            mutate(bad)
            with self.assertRaises(runner.Refusal):
                runner.decode_state(runner.encode_state(bad), self.runner.plan, self.runner.plan_sha256)
        with self.assertRaises(runner.Refusal):
            runner.decode_state(b"{", self.runner.plan, self.runner.plan_sha256)

    def test_check_refusal_counting(self):
        self.assertEqual(runner.check_refusals(b"pass a\nunknown b\nrefuse c\nrefuse  d\n"), 2)
        self.assertEqual(runner.check_refusals(b"pass refuse\n  refuse x\nrefused y\n"), 1)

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
                              "max_runtime_seconds": 600, "recovery_card": "S6-14-restore-timer-prestage"}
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
        self.assertEqual((last["failed_card"], last["recovery_card"]), ("S6-07", "S6-14-restore-timer-prestage"))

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

    # reboot
    def test_boot_cleanup_revokes_and_names_the_interrupted_card(self):
        self.start_in_flight(elapsed=5)
        self.assertEqual(self.runner.cmd_boot_cleanup(), runner.EXIT_OK)
        self.assert_revoked("revoked_on_reboot")
        self.assertEqual(self.state()["status"], "aborted_mid_card")
        self.assertIsNone(self.state()["in_flight"])
        self.assertEqual(self.audit()[-1]["recovery_card"], "S6-14-restore-timer-prestage")
        self.assertEqual(self.ops.signals, [])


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
        paths = {key: str(self.root) + value for key, value in schema.PRODUCTION_PATHS.items()}
        self.paths = paths
        self.plan_dict = make_plan(paths=paths, bundle_dir=str(self.root / "bundle"),
                                   issued_dir=str(self.root / "issued"),
                                   owner_uid=os.getuid(), owner_gid=os.getgid(),
                                   boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                   issued_utc_epoch=int(time.time()) - 60,
                                   expires_utc_epoch=int(time.time()) + 3600)

    def write(self, path, data, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(data)
        os.chmod(path, mode)

    def review(self, card_id, body):
        return (f"#!/usr/bin/bash\nset -euo pipefail\nCARD_NONCE_HEX=\nISSUED_AT=\n"
                f'if [ "${{1-}}" = --check ]; then echo "pass {card_id}"; exit 0; fi\n{body}\n').encode()

    def prepare(self, bodies, runtime=600):
        for card in self.plan_dict["cards"]:
            card["review_sha256"] = hashlib.sha256(self.review(card["id"], bodies[card["id"]])).hexdigest()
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
        now = int(time.time())
        for index, card in enumerate(self.plan_dict["cards"]):
            review = self.review(card["id"], bodies[card["id"]])
            self.write(f"{self.paths['review_dir']}/{card['id']}.sh", review)
            self.write(f"{self.root}/issued/{card['id']}-issued.sh", issue(review, nonce(index + 1), now))
        ops = self.Ops()
        run = runner.Runner(plan_bytes, ops, production=False)
        grant = hashlib.sha256(Path(self.paths["sudoers_path"]).read_bytes()).hexdigest()
        ops.write_state(run.state_path, runner.encode_state(runner.initial_state(run.plan_sha256, grant)))
        run.grant_owner = f"{os.getuid()}:{os.getgid()}"  # the test drop-in is not root's
        return run

    def test_three_real_cards_then_revoke(self):
        bodies = {cid: f"touch {self.root}/ran-{cid}" for cid in CARD_IDS}
        run = self.prepare(bodies)
        for _ in CARD_IDS:
            self.assertEqual(run.cmd_next(), runner.EXIT_OK)
        for cid in CARD_IDS:
            self.assertTrue((self.root / f"ran-{cid}").exists())
        self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))
        self.assertFalse(os.path.lexists(self.paths["review_dir"]))
        self.assertFalse(os.path.lexists(os.path.dirname(self.paths["runner_path"])))
        self.assertFalse(os.path.lexists(run.exec_dir))
        st = os.stat(run.state_path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        state = json.loads(Path(run.state_path).read_text())
        self.assertEqual((state["status"], state["revoked_event"]), ("revoked", "complete"))
        audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
        self.assertEqual(sum(1 for r in audit if r.get("event") == "completed"), 3)
        self.assertEqual(len(Path(self.paths["cards_log_path"]).read_text().splitlines()), 4)

    def test_symlinked_or_loose_issued_cards_refuse(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        for mutate in ("symlink", "mode", "hardlink"):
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
                else:
                    os.link(issued, self.root / "second-link.sh")
                self.assertEqual(run.cmd_next(), runner.EXIT_REFUSED)
                self.assertFalse(os.path.lexists(self.paths["sudoers_path"]))
                shutil.rmtree(self.root)
                self.root.mkdir(mode=0o700)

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
        signums = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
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

    def test_timer_stops_a_card_whose_runner_died_only_after_its_limit(self):
        bodies = {cid: "true" for cid in CARD_IDS}
        run = self.prepare(bodies, runtime=2)
        script = self.root / "orphan.sh"
        script.write_text("(trap '' TERM; sleep 60) &\nsleep 60\n")
        log = f"{run.output_dir}/orphan.log"
        handle = run.ops.spawn_card(str(script), log)
        st = run.ops.proc_stat(handle.pid)
        state = json.loads(Path(run.state_path).read_text())
        state["in_flight"] = {"card_id": "S6-05", "child_pid": handle.pid, "child_pgid": handle.pid,
                              "child_starttime_ticks": st[2], "started_monotonic_s": time.monotonic(),
                              "max_runtime_seconds": 2, "recovery_card": "S6-10-stop-recovery"}
        run.ops.write_state(run.state_path, runner.encode_state(state))
        started = time.monotonic()
        self.assertEqual(run.cmd_timer_expire(), runner.EXIT_OK)
        elapsed = time.monotonic() - started
        handle.wait(10)
        self.assertGreaterEqual(elapsed, 2 + runner.KILL_GRACE_SECONDS - 0.5)
        self.assertEqual([m for m in run.ops.group_members(handle.pid) if m[1] != "Z"], [])
        audit = [json.loads(line) for line in Path(run.audit_path).read_text().splitlines()]
        aborted = [r for r in audit if r.get("event") == "aborted_mid_card"][0]
        self.assertEqual((aborted["signal"], aborted["recovery_card"]), ("killed", "S6-10-stop-recovery"))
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
        with mock.patch.object(runner.sys, "stderr", new=mock.MagicMock()) as err:
            rc = action()
        return rc, "".join(call.args[0] for call in err.write.call_args_list)

    def assert_artifacts_removed(self):
        for key in ("sudoers_path", "review_dir"):
            self.assertFalse(os.path.lexists(self.paths[key]), key)
        self.assertFalse(os.path.lexists(os.path.dirname(self.paths["runner_path"])))

    def test_real_state_dir_replaced_by_a_file_still_revokes_and_reports_incomplete(self):
        for verb in ("boot_cleanup", "revoke", "timer_expire"):
            with self.subTest(verb=verb):
                self.reset_root()
                run = self.prepare({cid: "true" for cid in CARD_IDS})
                shutil.rmtree(self.paths["state_dir"])
                Path(self.paths["state_dir"]).write_bytes(b"")
                rc, written = self.run_quietly(getattr(run, f"cmd_{verb}"))
                self.assertEqual(rc, runner.EXIT_REVOKE_INCOMPLETE)
                self.assert_artifacts_removed()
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
                self.assert_artifacts_removed()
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
                            if json.loads(Path(run.state_path).read_text())["in_flight"]:
                                break
                        except (OSError, ValueError):
                            pass
                        time.sleep(0.05)
                    self.plant_marker(run.marker_path, kind)
                    codes.append(run.cmd_revoke())  # `next` holds the lock: the pending path
                revoker = threading.Thread(target=revoke_mid_card)
                with mock.patch.object(runner.sys, "stderr", new=mock.MagicMock()):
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
                                          "recovery_card": "S6-10-stop-recovery"}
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
                                  "recovery_card=S6-10-stop-recovery marker_error=EISDIR "
                                  f"persistence_error={error}", written)
                    self.assertIn("revoke_incomplete marker_error=EISDIR", written)
                    self.assertIn(f"persistence_error={error} failed_card=S6-05 "
                                  "recovery_card=S6-10-stop-recovery", written)

    def test_proc_stat_reads_this_process(self):
        st = runner.PosixOps().proc_stat(os.getpid())
        self.assertEqual(st[1], os.getpgrp())
        self.assertGreater(st[2], 0)


if __name__ == "__main__":
    unittest.main()
