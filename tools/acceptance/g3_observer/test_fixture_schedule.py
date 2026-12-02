"""Synthetic tests for the observer's open-minimal schedule steps and gate routes."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture_schedule import FixtureSchedule, canonical
from observer_files import Refused, monotonic_ms, publish_noreplace
from test_observer import wait_for

HERE = Path(__file__).resolve().parent
REQUEST = HERE.parent / "fixtures" / "open-minimal" / "request.json"


class FakeKey:
    def sign(self, message):
        return hashlib.sha512(message).digest()


def started_bytes(raw, request):
    return canonical(dict(request_sha256=list(hashlib.sha256(raw).digest()), origin_uptime_ms=100,
                          window_start_ms=request["issued_ms"] + 1, cutoff_ms=request["cutoff_ms"]))


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name)
        (self.run_dir / "out").mkdir()
        self.raw = canonical(json.loads(REQUEST.read_bytes()))
        self.request = json.loads(self.raw)
        self.started = started_bytes(self.raw, self.request)
        (self.run_dir / "request.json").write_bytes(self.raw)
        (self.run_dir / "started.json").write_bytes(self.started)

    def test_signed_drift_indices_run_after_every_regular_row(self):
        cases = [row["case"] for row in self.request["targets"]]
        drift = [i for i, case in enumerate(cases) if case == "RouteDrift"]
        regular = [i for i, case in enumerate(cases) if case != "RouteDrift"]
        self.assertTrue(drift and max(regular) > min(drift), "fixture must interleave signed drift rows")
        schedule = FixtureSchedule(self.run_dir)
        template = (f'["arx-open-minimal-schedule-v1","{hashlib.sha256(self.raw).hexdigest()}",'
                    f'"{hashlib.sha256(self.started).hexdigest()}",{json.dumps(regular).replace(" ", "")},'
                    f'{json.dumps(drift).replace(" ", "")}]')
        self.assertEqual(schedule.digest, hashlib.sha256(template.encode()).hexdigest())
        expected = [(phase, row) for row in regular for phase in ("RegularReady", "RegularComplete")]
        expected += [(phase, row) for row in drift for phase in ("DriftReady", "DriftStaged")]
        self.assertEqual(schedule.rows, expected)

    def test_steps_are_single_use_ordered_and_inside_the_window(self):
        schedule = FixtureSchedule(self.run_dir)
        key = FakeKey()
        start, cutoff = schedule.window
        first_phase, first_row = schedule.rows[0]
        with self.assertRaises(Refused):
            schedule.step(key, "RegularComplete", first_row, start)
        with self.assertRaises(Refused):
            schedule.step(key, first_phase, first_row + 1, start)
        with self.assertRaises(Refused):
            schedule.step(key, first_phase, first_row, start - 1)
        with self.assertRaises(Refused):
            schedule.step(key, first_phase, first_row, cutoff)
        schedule.step(key, first_phase, first_row, start + 5)
        signed = (self.run_dir / "out" / "step-000.bin").read_bytes()
        body = signed[64:]
        # crates/arxd/.../fixture_schedule/tests.rs asserts this field order.
        self.assertEqual(list(json.loads(body)), ["schedule", "request", "window", "next", "phase", "index",
                                                  "measured_ms"])
        self.assertEqual(body, canonical(json.loads(body)))
        self.assertEqual(signed[:64], FakeKey().sign(b"arx-open-minimal-step-v1\0" + body))
        second_phase, second_row = schedule.rows[1]
        with self.assertRaises(Refused):
            schedule.step(key, second_phase, second_row, start + 4)
        (self.run_dir / "out" / "step-001.bin").write_bytes(b"planted")
        with self.assertRaises(Exception):
            schedule.step(key, second_phase, second_row, start + 6)

    def test_transcript_requires_every_step_and_matching_after_controls(self):
        schedule = FixtureSchedule(self.run_dir)
        key = FakeKey()
        with self.assertRaises(Refused):
            schedule.transcript({"observations": []})
        now = schedule.window[0]
        afters = {}
        for phase, row in schedule.rows:
            now += 1
            schedule.step(key, phase, row, now)
            if phase == "RegularComplete":
                afters[row] = now
        report = {"observations": [{"after_ms": afters.get(i, 0)} for i in range(len(self.request["targets"]))]}
        transcript = schedule.transcript(report)
        steps = [json.loads((self.run_dir / "out" / f"step-{i:03}.bin").read_bytes()[64:])
                 for i in range(len(schedule.rows))]
        self.assertEqual(transcript, canonical(["arx-open-minimal-schedule-transcript-v1", schedule.digest,
                                                hashlib.sha256(canonical(steps)).hexdigest()]))
        moved = next(iter(afters))
        report["observations"][moved]["after_ms"] += 1
        with self.assertRaises(Refused):
            schedule.transcript(report)

    def test_full_profile_requests_have_no_schedule(self):
        request = dict(self.request)
        del request["profile"]
        del request["fixture_binding"]
        raw = canonical(request)
        (self.run_dir / "request.json").write_bytes(raw)
        (self.run_dir / "started.json").write_bytes(started_bytes(raw, request))
        with self.assertRaises(Refused):
            FixtureSchedule(self.run_dir)


class LiveObserverRefusalTests(unittest.TestCase):
    def test_live_receiver_refuses_open_minimal_before_arming(self):
        import observer_receive
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            (run / "request.json").write_bytes(canonical(json.loads(REQUEST.read_bytes())))
            with self.assertRaisesRegex(Refused, "schedule transcript cross-check"):
                observer_receive.collect(run, run / "key.pem", run / "pub.json", {})
            self.assertFalse((run / "out").exists())
            self.assertFalse((run / "tags.json").exists())


class FixtureGateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def gate(self, command, data=b""):
        env = dict(os.environ, SSH_ORIGINAL_COMMAND=command)
        return subprocess.run([sys.executable, "-I", "-B", str(HERE / "observer_gate.py"), "--root",
                               str(self.root)], input=data, env=env, capture_output=True, timeout=10)

    def new_run(self, request):
        result = self.gate("new")
        self.assertEqual(result.returncode, 0, result.stderr)
        run_id = result.stdout.decode().strip()
        run = self.root / "runs" / run_id
        raw = canonical(request)
        publish_noreplace(run / "request.json", raw)
        publish_noreplace(run / "started.json", started_bytes(raw, request))
        return run_id, run

    def test_fixture_routes_are_bounded_single_use_and_open_minimal_only(self):
        request = json.loads(REQUEST.read_bytes())
        rows = len(request["targets"])
        run_id, run = self.new_run(request)
        self.assertEqual(self.gate(f"put attempt-000 {run_id}", b"{}").returncode, 0)
        self.assertEqual((run / "attempt-000.json").read_bytes(), b"{}")
        self.assertEqual(self.gate(f"put attempt-000 {run_id}", b"[]").returncode, 2)
        self.assertEqual(self.gate(f"put attempt-{rows:03} {run_id}", b"{}").returncode, 2)
        self.assertEqual(self.gate(f"put attempt-001 {run_id}", b"x" * 4097).returncode, 2)
        self.assertEqual(self.gate(f"put lease {run_id}", b"{}").returncode, 0)
        self.assertEqual((run / "lease-ready.json").read_bytes(), b"{}")
        self.assertEqual(self.gate(f"put lease {run_id}", b"{}").returncode, 2)
        self.assertEqual(self.gate(f"put step-000 {run_id}", b"x" * 65).returncode, 2)
        self.assertEqual(self.gate(f"get attempt-000 {run_id}").returncode, 2)
        self.assertEqual(self.gate(f"get step-{2 * rows:03} {run_id}").returncode, 2)
        publish_noreplace(run / "out" / "step-000.bin", b"s" * 65)
        self.assertEqual(self.gate(f"get step-000 {run_id}").stdout, b"s" * 65)
        self.assertEqual(self.gate(f"get step-001 {run_id}").returncode, 3)

        full = dict(request)
        del full["profile"]
        del full["fixture_binding"]
        full_id, _ = self.new_run(full)
        for command in (f"put attempt-000 {full_id}", f"put lease {full_id}", f"get step-000 {full_id}"):
            self.assertEqual(self.gate(command, b"{}").returncode, 2, command)


    def test_malformed_requests_get_a_typed_refusal_not_a_traceback(self):
        target = {"case": "Host"}
        for body in (b"[]", b"null", b'"open-minimal"', b"5", b"{",
                     canonical({"profile": "open-minimal"}),
                     canonical({"targets": [target]}),
                     canonical({"profile": "open-minimal", "targets": []}),
                     canonical({"profile": "open-minimal", "targets": [1]}),
                     canonical({"profile": "open-minimal", "targets": {"0": target}})):
            result = self.gate("new")
            self.assertEqual(result.returncode, 0, result.stderr)
            run_id = result.stdout.decode().strip()
            run = self.root / "runs" / run_id
            publish_noreplace(run / "request.json", body)
            publish_noreplace(run / "started.json", b"{}")
            for command in (f"put attempt-000 {run_id}", f"put lease {run_id}", f"get step-000 {run_id}"):
                refused = self.gate(command, b"{}")
                self.assertEqual(refused.returncode, 2, (body, command, refused.stderr))
                self.assertTrue(refused.stderr.startswith(b"observer_gate: refused: "), (body, refused.stderr))
                self.assertNotIn(b"Traceback", refused.stderr)
            self.assertFalse((run / "attempt-000.json").exists())
            self.assertFalse((run / "lease-ready.json").exists())

    def test_ambiguous_deep_or_oversized_requests_get_a_typed_refusal(self):
        target = b'{"case":"Host"}'
        cases = {
            "deep nesting": b'{"profile":"open-minimal","targets":[' + b"[" * 5000 + b"]" * 5000 + b"]}",
            "nesting past the limit": b'{"profile":"open-minimal","targets":[{"case":"Host","x":'
                                      + b"[" * 40 + b"]" * 40 + b"}]}",
            "duplicate profile": b'{"profile":"other","profile":"open-minimal","targets":[' + target + b"]}",
            "duplicate nested key": b'{"profile":"open-minimal","targets":[{"case":"Host","case":"Vpn"}]}',
            "non-finite NaN in ignored field": b'{"profile":"open-minimal","targets":[' + target
                                               + b'],"ignored":NaN}',
            "non-finite Infinity in ignored field": b'{"profile":"open-minimal","targets":[' + target
                                                    + b'],"ignored":Infinity}',
            "non-finite -Infinity in target": b'{"profile":"open-minimal","targets":[{"case":"Host","x":-Infinity}]}',
            "overflow float 1e999 in ignored field": b'{"profile":"open-minimal","targets":[' + target
                                                     + b'],"ignored":1e999}',
            "overflow float -1e999 in ignored field": b'{"profile":"open-minimal","targets":[' + target
                                                      + b'],"ignored":-1e999}',
            "oversized": b'{"profile":"open-minimal","targets":[' + target + b'],"pad":"'
                         + b"x" * (256 * 1024) + b'"}',
        }
        for name, body in cases.items():
            result = self.gate("new")
            self.assertEqual(result.returncode, 0, result.stderr)
            run_id = result.stdout.decode().strip()
            run = self.root / "runs" / run_id
            publish_noreplace(run / "request.json", body)
            publish_noreplace(run / "started.json", b"{}")
            for command in (f"put attempt-000 {run_id}", f"put lease {run_id}", f"get step-000 {run_id}"):
                refused = self.gate(command, b"{}")
                self.assertEqual(refused.returncode, 2, (name, command, refused.stderr[-300:]))
                self.assertTrue(refused.stderr.startswith(b"observer_gate: refused: "), (name, refused.stderr[-300:]))
                self.assertNotIn(b"Traceback", refused.stderr)
            self.assertFalse((run / "attempt-000.json").exists(), name)
            self.assertFalse((run / "lease-ready.json").exists(), name)


class ReceiverTagsTests(unittest.TestCase):
    def test_malformed_tag_entries_get_a_typed_refusal(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            good = b'[[0,"0a1b"],[3,"ff00","00ff"]]'
            for body, accepted in ((good, True), (b"[1]", False), (b'[["0","0a"]]', False),
                                   (b"[[0]]", False), (b'[[0,5]]', False), (b'{"0":["0a"]}', False),
                                   (b'[[0,"zz"]]', False), (b'[[128,"0a"]]', False),
                                   (b'[[0,"0a1"]]', False), (b'[[0,"abc"]]', False),
                                   (b'[[0,"0a","123"]]', False), (b'[[0,"0A"]]', False),
                                   (b'[[0,"a"]]', False), (b'[[0,""]]', False)):
                (run / "tags.json").write_bytes(body)
                result = subprocess.run([sys.executable, "-I", "-B", str(HERE / "observer_receive.py"),
                                         "tags", str(run)], capture_output=True, timeout=30)
                self.assertNotIn(b"Traceback", result.stderr, body)
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.split(), [b"0", b"0a1b", b"3", b"ff00", b"00ff"])
                else:
                    self.assertNotEqual(result.returncode, 0, body)
                    self.assertIn(b"observer_receive: refused: ", result.stderr, body)

@unittest.skipUnless(os.name == "nt", "Windows relay")
class FixtureRelayTests(unittest.TestCase):
    def test_relay_moves_each_step_attempt_and_record_in_schedule_order(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        mailbox, gate_root, log = root / "mailbox", root / "gate", root / "relay.log"
        mailbox.mkdir()
        gate_root.mkdir()
        proc = subprocess.Popen(["pwsh", "-NoProfile", "-File", str(HERE / "arx-observer-relay.ps1"),
                                 "-Mailbox", str(mailbox), "-GateShim", str(HERE / "observer_gate.py"),
                                 "-GateRoot", str(gate_root), "-Python", sys.executable,
                                 "-LogFile", str(log), "-StartTimeoutSec", "15"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        wait_for(lambda: log.exists() and "observer reachable" in log.read_text(encoding="utf-8"))
        # Signed order: drift row 0 precedes regular rows 1 (peer-driven) and 2.
        request = canonical({"profile": "open-minimal", "targets": [
            {"case": "RouteDrift"}, {"case": "LanInbound"}, {"case": "Host"}]})
        publish_noreplace(mailbox / "request.json", request)
        run = wait_for(lambda: next((r for r in (gate_root / "runs").glob("*") if (r / "request.json").exists()), None))
        publish_noreplace(run / "out" / "armed.sig", b"A" * 64)
        wait_for((mailbox / "armed.sig").is_file)
        publish_noreplace(mailbox / "started.json", canonical(dict(origin_uptime_ms=monotonic_ms(), cutoff_ms=60_000)))
        wait_for((run / "clock.json").is_file)
        for step, row in enumerate([1, 1, 2, 2, 0, 0]):
            body = bytes([step]) * 65
            publish_noreplace(run / "out" / f"step-{step:03}.bin", body)
            wait_for((mailbox / f"step-{step:03}.bin").is_file)
            self.assertEqual((mailbox / f"step-{step:03}.bin").read_bytes(), body)
            if step % 2 == 0 and row != 1:
                publish_noreplace(mailbox / f"attempt-{row:03}.json", b'{"row":%d}' % row)
                wait_for((run / f"attempt-{row:03}.json").is_file)
        self.assertFalse((run / "attempt-001.json").exists())
        for name in ("lease-ready.json", "refusals.json"):
            publish_noreplace(mailbox / name, b"{}")
            wait_for((run / name).is_file)
        for row in (0, 2):
            publish_noreplace(run / "out" / f"row-{row:03}.json", b"[%d]" % row)
            wait_for((mailbox / f"row-{row:03}.json").is_file)
        publish_noreplace(run / "out" / "capture.bin", b"B" * 65)
        _, errors = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 0, errors.decode(errors="replace"))
        self.assertEqual((mailbox / "capture.bin").read_bytes(), b"B" * 65)
        self.assertFalse((mailbox / "row-001.json").exists())


if __name__ == "__main__":
    unittest.main()
