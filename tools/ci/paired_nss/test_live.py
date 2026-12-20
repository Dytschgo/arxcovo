"""Offline dispatch, pin, lifecycle and evidence checks. Never start a guest."""

import contextlib
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import live

boots = live.boots
dispatch = live.live_dispatch
stage = live.stage
SHA = "ab" * 20
ENV = {
    "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo", "GITHUB_REPOSITORY_OWNER": "Dytschgo",
    "GITHUB_ACTOR": "Dytschgo", "GITHUB_TRIGGERING_ACTOR": "Dytschgo",
    "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/linux-paired-nss-live.yml@refs/heads/main",
    "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "42",
    "ARX_VISIBILITY": "public", "ARX_PRIVATE": "false", "ARX_FORK": "false",
    "GITHUB_SHA": SHA, "GITHUB_WORKFLOW_SHA": SHA, "ARX_EXPECTED_SHA": SHA,
}
RUN = {"id": 42, "run_attempt": 1, "event": "workflow_dispatch", "head_branch": "main",
       "head_sha": SHA, "actor": {"login": "Dytschgo"},
       "repository": {"full_name": "Dytschgo/arxcovo", "private": False}}
HISTORY = {"total_count": 1, "workflow_runs": [RUN]}
HEAD = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA}}
BIN = "usr/libexec/arxcovo/"
ROLES = {BIN + "candidate": b"private candidate", BIN + "gnu": b"private gnu"}


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


class Dispatch(unittest.TestCase):
    def test_exact_context(self):
        with patch.dict(os.environ, ENV, clear=True):
            self.assertEqual(dispatch.context(), SHA)
            for key in ENV:
                with self.subTest(key=key), patch.dict(os.environ, {key: "other"}):
                    self.assertRaises(ValueError, dispatch.context)
            for sha in (SHA.upper(), SHA[:-1], SHA + "\n", "g" * 40, ""):
                with patch.dict(os.environ, ARX_EXPECTED_SHA=sha, GITHUB_SHA=sha, GITHUB_WORKFLOW_SHA=sha):
                    self.assertRaises(ValueError, dispatch.context)

    def test_bounded_read_header_is_private(self):
        deadline = time.monotonic_ns() + 10**9
        with patch.object(subprocess, "run") as run:
            run.return_value.stdout = b'{"ok":true}200'
            run.return_value.returncode = 0
            self.assertEqual(dispatch._get("git/ref/heads/main", deadline, token="fixture-only"), {"ok": True})
            argv, = run.call_args.args
            self.assertNotIn("fixture-only", str(argv))
            self.assertIn("@-", argv)
            self.assertEqual(run.call_args.kwargs["input"], b"Authorization: Bearer fixture-only\n")
            self.assertEqual(argv[-1], "https://api.github.com/repos/Dytschgo/arxcovo/git/ref/heads/main")
            self.assertIn("--max-filesize", argv)
            self.assertIn("--disable", argv)
            self.assertNotIn("--location", argv)
            self.assertLessEqual(run.call_args.kwargs["timeout"], 1)
            self.assertEqual(set(run.call_args.kwargs["env"]), {"LC_ALL", "PATH"})
            for invalid in (b"{}302", b"{}403", b"error200", b" " * 262145 + b"200"):
                run.return_value.stdout = invalid
                self.assertRaises(ValueError, dispatch._get, "git/ref/heads/main", deadline, token="fixture-only")

    def test_bounded_failure_code_without_response_data(self):
        with patch.object(subprocess, "run") as run:
            for code, response, label in ((22, b"private403", "curl=22 http=403"),
                                          (6, b"000", "curl=6 http=000"),
                                          (28, b"private", "curl=28 http=unknown"),
                                          (0, b"private302", "curl=0 http=302")):
                run.return_value = subprocess.CompletedProcess([], code, response)
                with self.assertRaises(dispatch.ReadError) as failure:
                    dispatch._get("git/ref/heads/main", time.monotonic_ns() + 10**9, token="fixture-only")
                self.assertEqual(live._failure(failure.exception), "main " + label)

    def test_pr_read_check_cannot_authorize_boot(self):
        with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request", ARX_BASE_SHA=SHA,
                        GH_TOKEN="fixture-only"), patch.object(dispatch, "_get") as get:
            get.side_effect = [HISTORY, HEAD]
            dispatch.check_reads()
            self.assertEqual(get.call_count, 2)
            self.assertNotIn("GH_TOKEN", os.environ)
            self.assertIsNone(boots._active.get())
            get.side_effect = [HISTORY, HEAD | {"object": {"type": "commit", "sha": "0" * 40}}]
            os.environ["GH_TOKEN"] = "fixture-only"
            self.assertRaises(ValueError, dispatch.check_reads)

    def test_missing_or_invalid_header_stops_before_curl(self):
        with patch.object(subprocess, "run") as run:
            for invalid in ("", "embedded space", "first\nsecond", "x" * 4097):
                with patch.dict(os.environ, GH_TOKEN=invalid):
                    self.assertRaises(ValueError, dispatch.take_token)
                    self.assertNotIn("GH_TOKEN", os.environ)
            run.assert_not_called()

    def test_only_reviewed_measurement_matches_units_and_executables(self):
        expected = {name: pin(data) for name, data in live.guest_units.units().items()}
        # W9-P2 measurement target: 4d06855409e94c09b55a266c55b3a683feac459b (post-#1088)
        expected[BIN + "candidate"] = (
            288086920, "1ea519313334db9690ff8239bd8edfd0035e625176a403afed579fc1d1a00211")
        expected[BIN + "gnu"] = (
            292078552, "a0d8dfff712103621cd08be2f38a513ba042a396e24a4f4dcf5193a956255270")
        self.assertEqual(stage._ROLE_PINS, expected)
        for role in (BIN + "candidate", BIN + "gnu"):
            self.assertLessEqual(expected[role][0], stage.base_stage.MAX_ROLE)
        self.assertRaises(ValueError, stage._trusted, ROLES | live.guest_units.units())


class Live(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.job = self.parent / "arxcovo-paired-build"
        self.start = time.monotonic_ns() - 10**9
        self.end = self.start + 780_000_000_000
        self.enterContext(patch.dict(os.environ, ENV | {
            "ARX_HOSTED_START_NS": str(self.start), "RUNNER_TEMP": str(self.parent),
            "ImageVersion": "20261214.36.1",
        }, clear=True))
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.enterContext(patch.object(boots, "_host"))
        self.runner = self.enterContext(patch.object(stage.qemu_runtime, "_host"))
        self.get = self.enterContext(patch.object(dispatch, "_get", side_effect=[HISTORY, HEAD] * 2))
        self.build = self.enterContext(patch.object(live.role_build, "build_roles", side_effect=self.build_job))
        self.units = live.guest_units.units()
        pins = {name: pin(data) for name, data in (ROLES | self.units).items()}
        self.enterContext(patch.object(stage, "_ROLE_PINS", pins))
        self.staged = self.enterContext(patch.object(stage, "_staged", side_effect=self.staging))
        self.pair = self.enterContext(patch.object(boots, "run_pair", side_effect=self.run_pair))
        self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError))
        self.closed = False

    def invoke(self):
        os.environ["GH_TOKEN"] = "fixture-only"
        status = live.main()
        self.assertNotIn("GH_TOKEN", os.environ)
        return status

    def tearDown(self):
        self.assertIsNone(boots._active.get())
        self.assertEqual(list(self.parent.iterdir()), [])
        log = self.stdout.getvalue() + self.stderr.getvalue()
        self.assertNotIn("private", log)
        self.assertNotIn("fixture-only", log)
        self.assertNotIn(str(self.parent), log)

    def build_job(self, job, deadline, *, live):
        self.assertNotIn("GH_TOKEN", os.environ)
        self.assertEqual((job, deadline, live), (self.job, self.end, True))
        self.assertTrue(job.is_dir())
        return ROLES.copy()

    @contextlib.contextmanager
    def staging(self, start, end, roles):
        self.assertFalse(self.job.exists())
        self.assertEqual((start, end, roles), (self.start, self.end, ROLES | self.units))
        self.blobs = tuple(boots.Blob(i + 5, 512, bytes([i]) * 32) for i in range(5))
        try:
            yield self.blobs, self.parent
        finally:
            self.closed = True

    def run_pair(self, inputs, *, started_ns, deadline_ns):
        self.assertNotIn("GH_TOKEN", os.environ)
        self.assertIs(boots._active.get()[0], inputs)
        self.assertEqual((started_ns, deadline_ns), (self.start, self.end))
        self.assertFalse(self.closed)
        return {name: {"elapsed_ms": 500 + index, "record": record.decode().strip(),
                       "verified_sha256": [b.sha256.hex() for b in (*self.blobs[:3], self.blobs[index])]}
                for name, index, record in (("A", 3, boots.CONTROL), ("B", 4, boots.CHANGED))}

    def test_single_cutoff_exact_bundle_and_sanitized_results(self):
        with patch.object(os, "access", return_value=False) as access:
            self.assertEqual(self.invoke(), 0)
        access.assert_called_with("/dev/kvm", os.R_OK | os.W_OK)
        self.assertTrue(self.closed)
        self.pair.assert_called_once()
        self.assertEqual([call.kwargs for call in self.get.call_args_list], [{"token": "fixture-only"}] * 4)
        self.assertEqual([call.args for call in self.get.call_args_list], [
            ("actions/workflows/linux-paired-nss-live.yml/runs?event=workflow_dispatch&head_sha="
             + SHA + "&per_page=2", self.end), ("git/ref/heads/main", self.end)] * 2)
        log = self.stdout.getvalue()
        self.assertIn(" image=20261214.36.1 ", log)
        self.assertIn("accel=tcg,thread=single kvm_rw_access=no", log)
        self.assertIn("PASS test-linked", log)
        self.assertIn(boots.CONTROL.decode().strip(), log)
        self.assertIn(boots.CHANGED.decode().strip(), log)
        self.assertIn(stage.base_stage.LOCK_SHA256, log)
        self.assertIn(stage.qemu_runtime.LOCK_SHA256, log)
        self.assertEqual(log.count("sealed "), 5)
        self.assertEqual(log.count("verified test-linked "), 6)

    def test_live_evidence_identifies_previous_runner_during_rollout(self):
        with patch.dict(os.environ, ImageVersion="20261129.15.1"):
            self.assertEqual(self.invoke(), 0)
        self.assertIn(" image=20261129.15.1 ", self.stdout.getvalue())

    def test_control_hints_remain_advisory_and_bounded_on_transport_failure(self):
        console = boots._Console()
        for role, code in (("lookup", 29), ("candidate", 105), ("observer", 119)):
            console.feed(f"private arx-{role}.service: Main process exited, code=exited, status={code}/n/a\n".encode())
        self.pair.side_effect = boots.BootError("A transport deadline", step="challenge-echo", events=console.events)
        self.assertEqual(self.invoke(), 1)
        message = self.stderr.getvalue()
        self.assertIn("FAIL paired NSS phase=boots at=A transport deadline step=challenge-echo", message)
        self.assertIn("candidate_stage=wait-witness candidate_challenge=received", message)
        self.assertIn("lookup_gate=mounts lookup_clock=refused-5-30s", message)
        self.assertIn("observer_stage=observer-control", message)
        self.assertNotIn("private", message)
        self.assertNotIn("PASS", self.stdout.getvalue())
        self.assertTrue(self.closed)

    def test_lookup_auth_refusal_is_sanitized_and_never_counts_as_a_proof(self):
        console = boots._Console()
        console.feed(b"private arx-lookup.service: Main process exited, code=exited, status=153/n/a\r\r\n")
        self.pair.side_effect = boots.BootError("A transport deadline", step="challenge-echo", events=console.events)
        self.assertEqual(self.invoke(), 1)
        message = self.stderr.getvalue()
        self.assertIn("lookup_step=auth-external-reply lookup_errno=access lookup_auth=sent-unconfirmed "
                      "lookup_uid_gid=fixed lookup_path=/run/dbus/system_bus_socket", message)
        for raw in ("private", "status=153", "arx-lookup.service"):
            self.assertNotIn(raw, message)
        self.assertNotIn("PASS", self.stdout.getvalue())
        self.assertTrue(self.closed)

    def test_candidate_hint_and_device_access_never_change_accelerator_or_failure(self):
        console = boots._Console()
        console.feed(b"systemd[1]: arx-candidate.service: Main process exited, code=exited, status=68/NOHOST\n")
        self.pair.side_effect = boots.BootError("A transport deadline", step="READY", events=console.events)
        with patch.object(os, "access", return_value=True):
            self.assertEqual(self.invoke(), 1)
        self.assertIn("accel=tcg,thread=single kvm_rw_access=yes", self.stdout.getvalue())
        self.assertIn("candidate_gate=candidate-hash guest_clock=expired-150s-plus", self.stderr.getvalue())
        self.assertNotIn("PASS", self.stdout.getvalue())
        self.assertTrue(self.closed)

    def test_context_drift_never_builds_or_queries_history(self):
        for key, value in (("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_NAME", "pull_request"),
                           ("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_REF", "refs/tags/main"),
                           ("ARX_PRIVATE", "true"), ("ARX_FORK", "true"), ("ARX_VISIBILITY", "internal"),
                           ("LD_PRELOAD", ""), ("DyLd_other", "private"), ("GLIBC_TUNABLES", ""),
                           ("ARX_HOSTED_START_NS", str(self.start - boots.BUDGET_NS))):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                self.assertEqual(self.invoke(), 1)
        self.runner.side_effect = ValueError("private")
        self.assertEqual(self.invoke(), 1)
        self.get.assert_not_called()
        self.build.assert_not_called()

    def test_legacy_gates_do_not_admit_dispatch_and_live_refuses_legacy(self):
        self.assertRaises(ValueError, stage._admit, self.start, self.end)
        self.assertRaises(ValueError, live.measure_roles.measure, self.start, self.end)
        for event in ("pull_request", "push"):
            with patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_BASE_REF="main",
                            GITHUB_HEAD_REF="test/linux-paired-account-boots"):
                stage._admit(self.start, self.end)
                self.assertRaises(ValueError, stage._admit_live, self.start, self.end)
        self.build.assert_not_called()

    def test_missing_duplicate_wrong_or_unavailable_history_and_moved_head(self):
        for bad in ({"total_count": 0, "workflow_runs": []}, HISTORY | {"total_count": 2},
                    HISTORY | {"workflow_runs": [RUN, RUN]}, OSError("private"),
                    *(HISTORY | {"workflow_runs": [RUN | change]} for change in (
                        {"id": 43}, {"event": "push"}, {"run_attempt": 2}, {"head_branch": "other"},
                        {"head_sha": "0" * 40}, {"actor": {"login": "other"}},
                        {"repository": RUN["repository"] | {"private": True}}))):
            self.get.side_effect = [bad, HEAD]
            self.assertEqual(self.invoke(), 1)
        self.get.side_effect = [HISTORY, HEAD | {"object": {"type": "commit", "sha": "0" * 40}}]
        self.assertEqual(self.invoke(), 1)
        self.build.assert_not_called()
        self.pair.assert_not_called()

    def test_late_dispatch_or_main_drift_closes_staging_without_launch(self):
        for late in ([HISTORY | {"total_count": 2}], [HISTORY, HEAD | {"ref": "other"}]):
            self.closed = False
            self.get.side_effect = [HISTORY, HEAD, *late]
            self.assertEqual(self.invoke(), 1)
            self.assertTrue(self.closed)
        self.pair.assert_not_called()

    def test_drift_or_build_error_never_stages(self):
        for bad in (ValueError("private"), {BIN + "gnu": b"private"},
                    ROLES | {BIN + "gnu": b"private Gnu"}, ROLES | {"extra": b"private"}):
            self.get.side_effect = [HISTORY, HEAD]
            self.build.side_effect = [bad]
            self.assertEqual(self.invoke(), 1)
            self.assertFalse(self.job.exists())
        self.staged.assert_not_called()
        self.pair.assert_not_called()

    def test_no_success_on_late_failure_or_unexpected_record(self):
        for failure in (boots.BootError("B transport receipt"), boots.BootError("private"),
                        {"A": {"elapsed_ms": 1, "record": "private"}, "B": {}}):
            self.get.side_effect = [HISTORY, HEAD] * 2
            self.pair.side_effect = [failure]
            self.assertEqual(self.invoke(), 1)
            self.assertTrue(self.closed)
        self.assertNotIn("PASS", self.stdout.getvalue())
        self.assertIn("B transport receipt", self.stderr.getvalue())

    def test_only_constant_transport_details_reach_live_failure(self):
        console = boots._Console()
        console.feed(b"\xff::warning::private 987654\nsystemd[1]: Stopped arx-observer.service.\n"
                     b"systemd[1]: arx-candidate.service: Failed with result 'private'.\n")
        self.pair.side_effect = boots.BootError("A transport deadline", step="READY",
                                               events=console.events | {"private", "987654"})
        self.assertEqual(self.invoke(), 1)
        self.assertTrue(self.closed)
        self.assertNotIn("PASS", self.stdout.getvalue())
        self.assertRegex(self.stderr.getvalue(), r"^FAIL paired NSS phase=boots at=A transport deadline "
                         r"step=READY console=serial,systemd,observer-stopped,candidate-failed elapsed_ms=\d+\n$")
        for step in boots._STEPS:
            error = boots.BootError("B transport truncated", step=step, events={"panic", "private"})
            self.assertEqual(live._failure(error), f"B transport truncated step={step} console=panic")
        for label, step, expected in (
            ("A transport deadline", "READY\n::error::private", "A transport deadline"),
            ("B inputs digest", "READY", "B inputs digest"),
            ("B transport exit step=READY console=private", "EOF", "entry"),
        ):
            error = boots.BootError(label, step=step, events={"private", "kernel"})
            self.assertEqual(live._failure(error), expected)

    def test_cleanup_counts_against_original_budget(self):
        with patch.object(time, "monotonic_ns", return_value=self.start + 10**9) as clock:
            def expire(*args, **kwargs):
                result = self.run_pair(*args, **kwargs)
                clock.return_value = self.end
                return result

            self.pair.side_effect = expire
            self.assertEqual(self.invoke(), 1)
        self.assertIn("phase=cleanup at=deadline", self.stderr.getvalue())
        self.assertNotIn("PASS", self.stdout.getvalue())
