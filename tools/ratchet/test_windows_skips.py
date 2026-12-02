import io
from contextlib import redirect_stderr, redirect_stdout
import unittest
from unittest.mock import MagicMock, patch

from collect_ci import (
    MAX_JOB_LOG_BYTES, WINDOWS_SKIP_METRIC, collect_windows_skips, gh_job_log,
    windows_skip_observation, windows_skip_report,
)
from ratchet import ROOT, check_windows_skips, load_snapshot


SELF_TEST = """2026-12-02T02:16:49.9614221Z Windows nextest coverage: 1 scratch + 2 NTFS = 3 runnable tests, no overlaps
2026-12-02T02:16:49.9615853Z Windows runner scratch filesystem: exFAT
2026-12-02T02:16:50.0512256Z Windows nextest partition and NTFS scratch helper regressions passed
"""
COVERAGE = "2026-12-02T02:19:14.8955503Z Windows nextest coverage: 2231 scratch + 232 NTFS = 2463 runnable tests, no overlaps\n"
REFS = "2026-12-02T02:19:14.9106812Z Windows runner scratch filesystem: ReFS\n"
NTFS = REFS.replace("ReFS", "NTFS")
WARNING = (
    "2026-12-02T02:19:14.9128484Z ##[warning]Intentionally skipping 232 NTFS-dependent Windows tests "
    "on ReFS runner scratch. See https://github.com/Dytschgo/arxcovo/issues/533\n"
)
SCRATCH_START = (
    "2026-12-02T02:19:15.1653553Z \x1b[32;1m    Starting\x1b[0m \x1b[1m2231\x1b[0m tests across "
    "\x1b[1m29\x1b[0m binaries (284 tests skipped)\n"
)
NTFS_START = "2026-12-02T02:23:49.1328290Z     Starting 232 tests across 1 binary (1835 tests and 28 binaries skipped)\n"
NEXT_STEP = "2026-12-02T02:28:49.1328290Z ##[group]Run python -I -B scripts/check-bound-sqlite.py\n"
REFS_LOG = SELF_TEST + COVERAGE + REFS + WARNING + SCRATCH_START
NTFS_LOG = SELF_TEST + COVERAGE + NTFS + SCRATCH_START + NTFS_START
VHDX_SELF_TEST = """2026-12-02T03:01:49.9614221Z Windows nextest coverage: 1 scratch + 2 NTFS = 3 runnable tests, no overlaps
2026-12-02T03:01:50.0512256Z Windows nextest partition regressions passed
2026-12-02T03:01:50.9128484Z Windows runner scratch filesystem: exFAT (volume 60183151-967b-42a3-b34c-ad8c38d1d8ef)
2026-12-02T03:01:50.9128484Z Windows runner scratch filesystem: ReFS (volume 60183151-967b-42a3-b34c-ad8c38d1d8ef)
2026-12-02T03:01:51.1328290Z Windows NTFS VHDX setup, probe and cleanup regressions passed
"""
VHDX_REFS = "Windows runner scratch filesystem: ReFS (volume 205c101e-5d1e-43bb-9056-8b2667e5ffc1)\n"
VHDX_SETUP = """Windows NTFS VHDX probe: E:\\ filesystem NTFS (volume cbc66956-fa46-447f-a509-0cbb535fc19d)
Windows NTFS VHDX setup elapsed: 1942 ms
"""
VHDX_REFS_LOG = VHDX_SELF_TEST + COVERAGE + VHDX_REFS + VHDX_SETUP + SCRATCH_START + NTFS_START
VHDX_NTFS_LOG = VHDX_SELF_TEST + COVERAGE + VHDX_REFS.replace("ReFS", "NTFS") + SCRATCH_START + NTFS_START


class WindowsSkipTests(unittest.TestCase):
    def test_refs_log_reads_only_production_skip_warning(self):
        mocked = WARNING.replace("skipping 232", "skipping 2")
        for prefix in ("##[warning]", "::warning::"):
            log = mocked + REFS_LOG.replace("##[warning]", prefix)
            self.assertEqual(windows_skip_report(log + NEXT_STEP + WARNING), (232, "ReFS"))

    def test_both_partitions_prove_zero_even_on_refs(self):
        self.assertEqual(windows_skip_report(NTFS_LOG), (0, "NTFS"))
        self.assertEqual(windows_skip_report(VHDX_NTFS_LOG), (0, "NTFS"))
        self.assertEqual(windows_skip_report(VHDX_REFS_LOG), (0, "ReFS"))

    def test_self_test_only_is_not_an_observation(self):
        self.assertIsNone(windows_skip_report(SELF_TEST))
        self.assertIsNone(windows_skip_report(VHDX_SELF_TEST))
        self.assertIsNone(windows_skip_report(SELF_TEST + NEXT_STEP + COVERAGE + REFS + WARNING))
        self.assertIsNone(windows_skip_report(COVERAGE + REFS + WARNING))

    def test_malformed_or_incomplete_production_log_is_rejected(self):
        for log in (
            REFS_LOG.replace("= 2463", "= 9999"),
            REFS_LOG.replace("no overlaps", "no overlaps maybe"),
            REFS_LOG.replace("skipping 232", "skipping 233"),
            REFS_LOG.replace("skipping 232", "skipping -232"),
            REFS_LOG.replace("/533", "/532"),
            REFS_LOG.replace(WARNING, WARNING + WARNING),
            REFS_LOG.replace(REFS, NTFS),
            REFS_LOG.replace(REFS, ""),
            REFS_LOG.replace(WARNING, ""),
            NTFS_LOG.replace(NTFS_START, NEXT_STEP + NTFS_START),
            REFS_LOG + NTFS_START,
            VHDX_REFS_LOG.replace(NTFS_START, ""),
            VHDX_REFS_LOG.replace("205c101e-5d1e-43bb-9056-8b2667e5ffc1", "bad-guid"),
        ):
            with self.subTest(log=log), self.assertRaises(ValueError):
                windows_skip_report(log)

    def test_five_runs_keep_refs_maximum_across_newer_ntfs_runs(self):
        runs = [{"id": n, "run_number": n, "run_attempt": 1} for n in range(1, 8)]
        runs.append({"id": 7, "run_number": 7, "run_attempt": 2})
        logs = {1: REFS_LOG, 3: REFS_LOG, 4: REFS_LOG, 5: VHDX_REFS_LOG}

        def observe(run_id, attempt):
            self.assertEqual(attempt, 2 if run_id == 7 else 1)
            skipped, fs = windows_skip_report(logs.get(run_id, VHDX_NTFS_LOG))
            return {"skipped": skipped, "filesystem": fs}

        with patch("collect_ci.windows_skip_observation", side_effect=observe):
            value, details = collect_windows_skips(runs)
            self.assertEqual(value, 232)
            self.assertEqual([sample["run_id"] for sample in details["samples"]], [7, 6, 5, 4, 3])
            runs.extend({"id": n, "run_number": n, "run_attempt": 1} for n in (8, 9))
            self.assertEqual(collect_windows_skips(runs)[0], 0)
            runs.append({"id": 10, "run_number": 10, "run_attempt": 1})
            value, details = collect_windows_skips(runs)
            self.assertIsNone(value)
            self.assertIn("No production Windows nextest report from a ReFS runner", details["reason"])

    def test_malformed_sample_cannot_be_used_to_confirm_zero(self):
        rows = [{"id": n, "run_number": n, "run_attempt": 1} for n in (1, 2)]

        def observe(run_id, _attempt):
            if run_id == 2:
                raise ValueError("Invalid Windows nextest skip warning")
            return {"skipped": 0, "filesystem": "ReFS"}

        with patch("collect_ci.windows_skip_observation", side_effect=observe):
            value, details = collect_windows_skips(rows)
        self.assertIsNone(value)
        self.assertEqual(details["samples"][0]["reason"], "Invalid Windows nextest skip warning")

    def test_attempt_uses_only_the_completed_windows_job_available_at_that_attempt(self):
        job = {"id": 81, "status": "completed", "run_attempt": 1, "runner_id": 7,
               "started_at": "2026-12-02T02:00:00Z", "steps": []}
        payload = {
            "listed": 3, "total_count": 3, "attempts": [1, 2, 3],
            "windows": [job, job | {"id": 83, "run_attempt": 3}],
        }
        with patch("collect_ci.gh_json", return_value=payload) as api, \
             patch("collect_ci.gh_job_log", return_value=REFS_LOG) as log:
            self.assertEqual(windows_skip_observation(42, 2), {
                "job_id": 81, "job_attempt": 1, "skipped": 232, "filesystem": "ReFS",
            })
            self.assertEqual(api.call_args.args[0], "runs/42/jobs?filter=all&per_page=100")
            log.assert_called_once_with(81)

    def test_nonexistent_attempt_cannot_reuse_an_earlier_windows_job(self):
        job = {"id": 81, "status": "completed", "run_attempt": 1, "runner_id": 7,
               "started_at": "2026-12-02T02:00:00Z", "steps": []}
        payload = {"listed": 1, "total_count": 1, "attempts": [1], "windows": [job]}
        with patch("collect_ci.gh_json", return_value=payload), patch("collect_ci.gh_job_log") as log:
            with self.assertRaisesRegex(ValueError, "Requested CI attempt does not exist"):
                windows_skip_observation(42, 999)
            log.assert_not_called()

    def test_logs_are_bounded_at_the_actions_api(self):
        process = MagicMock()
        process.stdout = io.BytesIO(b"x" * (MAX_JOB_LOG_BYTES + 2))
        process.poll.return_value = None
        with patch("collect_ci.subprocess.Popen") as start:
            start.return_value.__enter__.return_value = process
            with self.assertRaisesRegex(ValueError, "read limit"):
                gh_job_log(81)
        self.assertEqual(process.stdout.tell(), MAX_JOB_LOG_BYTES + 1)
        process.kill.assert_called_once_with()

    def test_guard_rejects_one_extra_skip_and_accepts_zero(self):
        row = load_snapshot(ROOT / "metrics/baseline.json")[WINDOWS_SKIP_METRIC]
        self.assertEqual((row["status"], row["noise_band"]), ("measured", 0))
        for cap, count, status in [(232, 0, 0), (232, 232, 0), (232, 233, 1), (0, 1, 1)]:
            out, errors = io.StringIO(), io.StringIO()
            with (
                self.subTest(cap=cap, count=count),
                patch("ratchet.load_snapshot", return_value={WINDOWS_SKIP_METRIC: row | {"value": cap}}),
                patch("ratchet.windows_skip_observation", return_value={"job_id": 81, "skipped": count}),
                redirect_stdout(out),
                redirect_stderr(errors),
            ):
                self.assertEqual(check_windows_skips(ROOT, 42, 2), status)
            self.assertIn(f"{WINDOWS_SKIP_METRIC}: {cap} -> {count}", out.getvalue())
            self.assertEqual(WINDOWS_SKIP_METRIC in errors.getvalue(), bool(status))

    def test_guard_requires_production_evidence(self):
        with patch("ratchet.windows_skip_observation", return_value={"job_id": 81, "skipped": None}), \
             self.assertRaisesRegex(ValueError, "no production nextest report"):
            check_windows_skips(ROOT, 42, 1)
