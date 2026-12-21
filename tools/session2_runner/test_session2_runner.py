"""Session 2 runner state machine tests.

Fake host operations exercise every transition on any OS. On Linux the real
PosixOps run unprivileged against a temporary tree with real bash, process
groups and signals (systemctl and visudo are stubbed).
"""

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import build_runner
import plan_schema as schema
import session2_runner as runner
from test_plan_schema import CARD_IDS, NOW, BOOT_ID, encode, issue, make_plan, nonce, review_bytes

TERM, KILL = runner.SIGTERM, runner.SIGKILL
LINUX = sys.platform.startswith("linux") and os.path.exists("/usr/bin/bash")


class FakeHandle:
    def __init__(self, ops, pid, behavior):
        self.ops = ops
        self.pid = pid
        self.rc = behavior.get("rc", 0)
        self.runtime = behavior.get("runtime", 1.0)
        self.ignore_term = behavior.get("ignore_term", False)
        self.on_poll = behavior.get("on_poll")
        self.start = ops.mono
        self.killed = None

    def alive(self):
        return self.killed is None and (self.runtime is None
                                        or self.ops.mono < self.start + self.runtime)

    def poll(self):
        if self.on_poll:
            self.on_poll(self)
        if self.killed is not None:
            return -self.killed
        if self.runtime is not None and self.ops.mono >= self.start + self.runtime:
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
        self.snap = "baseline"
        self.systemctl_calls = []
        self.next_pid = 4000

    def now(self):
        return int(NOW + (self.mono - 100.0))

    def monotonic(self):
        return self.mono

    def sleep(self, seconds):
        self.mono += seconds

    def boot_id(self):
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
        return self.state_bytes

    def write_state(self, path, data):
        self.state_bytes = data

    def append_line(self, path, line):
        self.lines.setdefault(path, []).append(line)

    def exists(self, path):
        return path in self.paths

    def create_marker(self, path):
        self.paths.add(path)

    def unlink(self, path):
        self.paths.discard(path)
        return True

    def remove_tree(self, path):
        self.paths = {p for p in self.paths if p != path and not p.startswith(path + "/")}
        return True

    def try_lock(self, path):
        if self.lock_busy:
            self.lock_busy -= 1
            if self.on_lock_wait:
                self.on_lock_wait()
            return None
        assert not self.locked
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
        return self.check

    def spawn_card(self, path):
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
        if handle is None:
            return None
        return ("S" if handle.alive() else "Z", pid, 1000 + pid)

    def killpg(self, pgid, sig):
        self.signals.append((pgid, sig, self.mono))
        handle = self.handles.get(pgid)
        if handle and (sig == KILL or not handle.ignore_term):
            handle.killed = sig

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
        self.ops.state_bytes = runner.encode_state(runner.initial_state(self.runner.plan_sha256))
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
        self.assertEqual([s[1] for s in self.ops.signals], [TERM, KILL])  # zombie leader keeps pgid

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
        state = runner.initial_state("0" * 64)
        with self.assertRaises(runner.Refusal):
            runner.decode_state(runner.encode_state(state), self.runner.plan, self.runner.plan_sha256)
        state = runner.initial_state(self.runner.plan_sha256)
        for mutate in (lambda s: s.update(extra=1), lambda s: s.update(next_index=4),
                       lambda s: s.update(status="paused"), lambda s: s.update(expired=0)):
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

    def test_timer_expiry_never_kills_a_card_within_its_runtime(self):
        self.start_in_flight(elapsed=10)
        grant_seen = []
        self.ops.on_lock_wait = lambda: grant_seen.append(self.runner.plan.sudoers_path in self.ops.paths)
        self.ops.lock_busy = 30
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual(self.ops.signals, [])
        self.assertEqual(set(grant_seen), {False}, "grant must be gone while waiting")
        self.assert_revoked("revoked_by_timer_after_inflight_finish")

    def test_timer_expiry_kills_only_after_the_card_limit(self):
        self.start_in_flight(elapsed=590, behavior={"runtime": None, "ignore_term": True})
        self.ops.lock_busy = 30
        self.ops.stat_override = {}
        self.assertEqual(self.runner.cmd_timer_expire(), runner.EXIT_OK)
        self.assertEqual([s[:2] for s in self.ops.signals], [(5000, TERM), (5000, KILL)])
        started = self.ops.mono  # monotonic advanced through the wait
        self.assertGreater(self.ops.signals[0][2] - (100.0 - 590), 600)
        self.assertLess(self.ops.signals[0][2], started)
        self.assert_revoked("aborted_mid_card")
        last = self.audit()[-1]
        self.assertEqual((last["failed_card"], last["recovery_card"]), ("S6-07", "S6-14-restore-timer-prestage"))

    def test_timer_expiry_never_signals_a_reused_pid(self):
        self.start_in_flight(elapsed=700)
        self.ops.stat_override = {5000: ("S", 5000, 9999)}
        self.ops.lock_busy = 3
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
        ops.write_state(run.state_path, runner.encode_state(runner.initial_state(run.plan_sha256)))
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

    def test_proc_stat_reads_this_process(self):
        st = runner.PosixOps().proc_stat(os.getpid())
        self.assertEqual(st[1], os.getpgrp())
        self.assertGreater(st[2], 0)


if __name__ == "__main__":
    unittest.main()
