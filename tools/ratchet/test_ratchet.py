from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from collect_ci import (
    WINDOWS_SKIP_METRIC, attempts, ci_metrics, collect_ci, collect_windows_rust_jobs, nearest_rank, runner_interruption,
    windows_rust_job_metrics,
)
from collect_static import count_pedantic, issue_entries, known_issues, pedantic_lints, unsafe_blocks, workspace_code
from collect_mutants import (
    CARGO_MUTANTS_VERSION, ROOT, SCOPES, canonical_command, check_inactive, check_item, file_digest,
    MUTANT_LIST, baseline_tests, inactive_lines, item_digest, judge, list_argv, matrix, mutants_argv, phase_argv,
    pin_report, read_summary, score_percent, shard_slice, summarize,
)
import collect_mutants
import ratchet
from ratchet import GUARDED, compare, excluded, fitness, load_snapshot, main, metric, mutation_metric, snapshot


class StaticTests(unittest.TestCase):
    def test_known_issues_uses_only_entries_and_explicit_severity(self):
        roadmap = """- P1 outside section
## Known issues / later release
- **[P1] First issue.** This is open.
  - P2 nested evidence
- **Second issue.** P2 from review.
+ P3-4 from review.
* **Undeclared.** Later mentions P1.
-\t
- **Fixed in #7.** P1 from review.
~~~
- P1 in a code example
~~~
## Later
- P1 outside section
"""
        self.assertEqual(known_issues(roadmap), {
            "value": 15, "defaulted": 1, "closed": 1,
            "open_by_severity": {"P1": 1, "P2": 1, "P3": 2},
        })

    def test_missing_known_issues_section_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "heading not found"):
            known_issues("# Roadmap\n- P1 entry\n")

    def test_issue_entries_reject_malformed_roadmap(self):
        heading = "## Known issues / later release\n"
        fixtures = (
            ("# Roadmap\n- **Issue.**", "heading not found"),
            (heading + heading, "Duplicate known issues heading"),
            (heading + "- **Issue.\n", "expected a bold issue title"),
            (heading + "- Issue.\n", "expected a bold issue title"),
            (heading + "- **[P2]**\n", "empty or duplicate issue title"),
            (heading + "- **Issue.**\n- **Fixed: Issue.**\n", "empty or duplicate issue title"),
            (heading + "~~~\n- **Issue.**\n", "Unclosed fence"),
        )
        for roadmap, message in fixtures:
            with self.subTest(roadmap=roadmap):
                with self.assertRaisesRegex(ValueError, message):
                    issue_entries(roadmap)

    def test_unsafe_ignores_nonblocks_comments_and_literals(self):
        self.assertEqual(unsafe_blocks(r'''
            unsafe fn f() {}
            unsafe extern "C" {}
            unsafe trait T {}
            unsafe impl T for U {}
            // unsafe {}
            /* unsafe { /* nested */ } */
            let _ = "escaped quote \" unsafe { }";
            let _ = br##"unsafe { } "# embedded"##;
            let _ = cr#"unsafe {}"#;
            let _ = b'"';
            let _ = '\u{1234}';
            let _ = 'a';
            fn life<'a>(s: &'a str) {}
            unsafe /* trivia */ { unsafe
                { } }
        '''), 2)

    def test_workspace_line_boundary_and_scope(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            (root / "member").mkdir()
            (root / "member" / "exact.rs").write_bytes(b"\r\n" * 2000)
            (root / "member" / "over.rs").write_bytes(b"\n" * 2000 + b"unsafe {}")
            outputs = [
                json.dumps({
                    "workspace_members": ["member"],
                    "packages": [{"id": "member", "manifest_path": str(root / "member/Cargo.toml")}],
                }).encode(),
                b"member/exact.rs\0vendor/ignored.rs\0member/over.rs\0",
            ]
            with patch("collect_static.command", side_effect=outputs):
                counts, scanned = workspace_code(root)
        self.assertEqual(counts, {"unsafe_blocks": 1, "rust_files_over_2000_lines": 1})
        self.assertEqual(scanned, 2)

    def test_clippy_group_and_json_filter_repeated_target_diagnostics(self):
        lints = pedantic_lints("all  irrelevant\n clippy::pedantic  clippy::foo-bar, clippy::baz\n")
        span = {"file_name": "lib.rs", "byte_start": 4, "byte_end": 7, "is_primary": True}

        def message(code, target, level="warning", spans=(span,)):
            return json.dumps({
                "reason": "compiler-message", "package_id": "workspace member",
                "target": {"name": target}, "message": {
                    "code": {"code": code} if code else None, "level": level,
                    "message": "fixture", "spans": spans,
                },
            })

        rows = [
            message("clippy::foo_bar", "lib"),
            message("clippy::foo_bar", "lib_test"),
            message("clippy::baz", "bin", spans=()),
            message("clippy::other", "bin"),
            message("clippy::baz", "bin", "note"),
            message(None, "bin"),
        ]
        with self.assertRaisesRegex(ValueError, "build-finished"):
            count_pedantic(rows, lints)
        rows.append('{"reason":"build-finished","success":true}')
        self.assertEqual(count_pedantic(rows, lints), 2)


class CiTests(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertEqual(nearest_rank([30, 20, 10, 40], 0.5), 20)
        self.assertEqual(nearest_rank([30, 20, 10, 40], 0.9), 40)

    def test_red_window_is_clipped_and_newer_results_win(self):
        now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        start = now - timedelta(days=7)

        def run(number, end, status="success", *, attempt=1, seconds=60, interrupted=False):
            return {
                "id": 100 + number, "run_number": number, "run_attempt": attempt,
                "status": "completed", "conclusion": status,
                "run_started_at": (end - timedelta(seconds=seconds)).isoformat(),
                "updated_at": end.isoformat(),
                "runner_interruption": interrupted,
            }

        rows = [run(n, start - timedelta(hours=30 - n)) for n in range(1, 21)]
        rows += [
            run(21, start - timedelta(minutes=10), "failure"),
            run(21, start + timedelta(minutes=30), attempt=2),
            run(22, start + timedelta(minutes=70), "failure"),  # Older than 23.
            run(23, start + timedelta(minutes=60)),
            run(24, now - timedelta(minutes=30), "failure", seconds=180, interrupted=True),
            run(25, now - timedelta(minutes=15), "cancelled", seconds=180),
            run(26, now + timedelta(minutes=1)),
        ]
        values, ids, ignored = ci_metrics(rows, now)
        self.assertEqual(values, {
            "ci_wall_p50_s": 60, "ci_wall_p90_s": 60, "main_red_minutes_per_week": 45,
        })
        self.assertEqual(ids, [123, *range(120, 101, -1)])
        self.assertEqual(ignored, [[124, 1]])

    def test_cancelled_runner_and_aggregate_gate_only_are_infrastructure(self):
        jobs = [
            {"name": "rust (macos-latest)", "conclusion": "cancelled", "steps": []},
            {"name": "verify (macos-latest)", "conclusion": "failure", "steps": [
                {"name": "Require every Rust and UI worker to succeed", "conclusion": "failure"},
            ]},
        ]
        payload = {"total_count": 2, "jobs": jobs}
        with patch("collect_ci.gh_json", return_value=payload) as api:
            self.assertTrue(runner_interruption({"id": 456, "run_attempt": 2}))
            self.assertEqual(api.call_args.args[0], "runs/456/attempts/2/jobs?per_page=100")
            jobs[1]["steps"].append({"name": "Test workspace", "conclusion": "failure"})
            self.assertFalse(runner_interruption({"id": 456, "run_attempt": 2}))

    def test_prior_attempt_must_match_identity_and_be_complete(self):
        latest = self.run_row(30, self.cutoff, run_attempt=2)
        prior = {**latest, "run_attempt": 1}
        with patch("collect_ci.gh_json", return_value=prior) as api:
            self.assertEqual(attempts(latest), [prior, latest])
            self.assertEqual(api.call_args.args[0], "runs/30/attempts/1")
        for change in ({"head_sha": "different"}, {"run_attempt": 2}, {"status": "in_progress"}):
            with self.subTest(change=change), patch("collect_ci.gh_json", return_value=prior | change):
                with self.assertRaisesRegex(ValueError, "attempt"):
                    attempts(latest)

    cutoff = datetime(2026, 11, 29, tzinfo=timezone.utc)

    @staticmethod
    def run_row(number, end, **changes):
        return {
            "id": number, "run_number": number, "run_attempt": 1,
            "head_sha": f"sha-{number}", "status": "completed", "conclusion": "success",
            "run_started_at": (end - timedelta(minutes=2)).isoformat(),
            "updated_at": end.isoformat(), **changes,
        }

    def test_paging_skips_newer_runs_and_seeds_from_older_page(self):
        def page(endpoint, _projection):
            if endpoint.endswith("/attempts/1/jobs?per_page=100"):
                return [{
                    "name": "rust (windows-latest)", "conclusion": "success", "runner_id": 7,
                    "started_at": (self.cutoff - timedelta(minutes=3)).isoformat(),
                    "completed_at": (self.cutoff - timedelta(minutes=1)).isoformat(),
                    "steps": [{"conclusion": "success", "started_at": (self.cutoff - timedelta(minutes=3)).isoformat()}],
                }]
            if endpoint.endswith("page=1"):
                return [self.run_row(n, self.cutoff) for n in range(130, 30, -1)]
            if endpoint.endswith("page=2"):
                return [self.run_row(n, self.cutoff) for n in range(30, 10, -1)] + [
                    self.run_row(10, self.cutoff - timedelta(days=8)),
                ]
            self.fail(f"Unexpected endpoint {endpoint}")

        skip_details = {"samples": [{"run_id": 30, "skipped": 232, "filesystem": "ReFS"}]}
        with (
            patch("collect_ci.gh_json", side_effect=page) as api,
            patch("collect_ci.collect_windows_skips", return_value=(232, skip_details)) as skips,
        ):
            values, details = collect_ci("sha-30", self.cutoff)
        self.assertEqual(api.call_count, 22)
        self.assertEqual(skips.call_args.args[0][0]["id"], 30)
        self.assertEqual(values, {
            "ci_wall_p50_s": 120, "ci_wall_p90_s": 120, "main_red_minutes_per_week": 0,
            "ci_windows_rust_job_p50_s": 120, "ci_windows_rust_job_p90_s": 120,
            "ci_windows_rust_job_cancels": 0,
            WINDOWS_SKIP_METRIC: 232,
        })
        self.assertEqual(details["ci_wall_p50_s"]["sample_run_ids"], list(range(30, 10, -1)))
        self.assertEqual(details["ci_wall_p90_s"]["sample_run_ids_from"], "ci_wall_p50_s")
        self.assertEqual(details["ci_windows_rust_job_p50_s"]["sample_run_ids"], list(range(30, 10, -1)))
        self.assertEqual(details["ci_windows_rust_job_p90_s"]["sample_run_ids_from"], "ci_windows_rust_job_p50_s")
        self.assertEqual(details["ci_windows_rust_job_cancels"]["sample_run_ids_from"], "ci_windows_rust_job_p50_s")
        self.assertEqual(details[WINDOWS_SKIP_METRIC], {"as_of": self.cutoff.isoformat(), **skip_details})

    def test_windows_job_p90_includes_timeout_cancels_and_excludes_never_started(self):
        observations = []
        for index in range(17):
            observations.append({
                "run_id": index, "conclusion": "success", "runner_id": 2,
                "started_at": "2026-11-29T00:00:00+00:00",
                "completed_at": "2026-11-29T00:11:40+00:00", "steps": [{"conclusion": "success"}],
            })
        for index in range(3):
            observations.append({
                "run_id": 17 + index, "conclusion": "cancelled" if index == 0 else "timed_out", "runner_id": 3,
                "started_at": "2026-11-29T00:00:00+00:00", "completed_at": "2026-11-29T00:20:06+00:00",
                "steps": [{"conclusion": "cancelled"}],
            })
        observations.append({
            "run_id": 20, "conclusion": "cancelled", "runner_id": None,
            "started_at": "2026-11-29T00:00:00+00:00", "completed_at": "2026-11-29T00:20:06+00:00", "steps": [],
        })
        observations.append({
            "run_id": 21, "conclusion": "cancelled", "runner_id": None, "started_at": "2026-11-29T00:00:00+00:00",
            "completed_at": "2026-11-29T00:20:06+00:00", "steps": [{"started_at": "bad step timestamp"}],
        })
        observations.append({
            "run_id": 22, "conclusion": "cancelled", "runner_id": 4, "started_at": "2026-11-29T00:00:00+00:00",
            "completed_at": None, "steps": [{"conclusion": "cancelled"}],
        })
        observations.append({
            "run_id": 23, "conclusion": "cancelled", "runner_id": 5,
            "started_at": "2026-11-29T00:00:00+00:00", "completed_at": "bad timestamp", "steps": [{"started_at": "bad"}],
        })
        values, details = windows_rust_job_metrics([
            {"run_id": row["run_id"], "jobs": [row]} for row in observations
        ])
        self.assertEqual(values["ci_windows_rust_job_p50_s"], 700)
        self.assertEqual(values["ci_windows_rust_job_p90_s"], 1206)
        self.assertEqual(values["ci_windows_rust_job_cancels"], 3)
        self.assertEqual(details["excluded_never_started_count"], 2)
        self.assertEqual(details["missing_job_observations"], [
            {"run_id": 21, "reason": "invalid start timestamp; job excluded as not started"},
            {"run_id": 22, "reason": "started job has no usable timestamps"},
            {"run_id": 23, "reason": "started job has no usable timestamps"},
        ])
        self.assertEqual(details["sample_run_ids"][-3:], [17, 18, 19])

    def test_windows_timing_uses_one_maximum_per_complete_shard_pair(self):
        def job(shard, seconds, *, conclusion="success", runner=7):
            return {
                "name": f"rust (windows-latest, shard {shard}/2)",
                "conclusion": conclusion,
                "runner_id": runner,
                "started_at": self.cutoff.isoformat(),
                "completed_at": (self.cutoff + timedelta(seconds=seconds)).isoformat(),
            }

        runs = [
            [job(1, 610), job(2, 500)],
            [job(2, 740, conclusion="timed_out"), job(1, 490)],
            [job(1, 900), job(2, 20, conclusion="cancelled", runner=None)],
            [job(1, 850)],
            [job(1, 660), job(2, 710), job(2, 710)],
            [job(1, 580), job(2, 580) | {"name": "rust (windows-latest)"}],
        ]
        rows = [self.run_row(number, self.cutoff) for number in range(1, len(runs) + 1)]
        with (
            patch("collect_ci.SAMPLE_SIZE", 2),
            patch("collect_ci.gh_json", side_effect=list(reversed(runs))),
        ):
            values, details = collect_windows_rust_jobs(rows, self.cutoff)
        self.assertEqual(values, {
            "ci_windows_rust_job_p50_s": 610,
            "ci_windows_rust_job_p90_s": 740,
            "ci_windows_rust_job_cancels": 1,
        })
        self.assertEqual(details["sample_run_ids"], [2, 1])
        self.assertEqual(details["excluded_never_started_count"], 1)
        self.assertEqual([row["run_id"] for row in details["missing_job_observations"]], [6, 5, 4])

    def test_windows_timing_includes_the_archive_handoff_and_parallel_checks(self):
        def job(suffix, start, end):
            return {
                "name": f"rust (windows-latest, {suffix})", "conclusion": "success", "runner_id": 7,
                "started_at": (self.cutoff + timedelta(seconds=start)).isoformat(),
                "completed_at": (self.cutoff + timedelta(seconds=end)).isoformat(),
            }

        base = [job("build", 10, 310), job("shard 1/2", 330, 610),
                job("shard 2/2", 350, 620), job("checks", 0, 200)]
        bad = [*base[:2], job("shard 2/2", 309, 620), base[-1]]
        slow_checks = [*base[:3], job("checks", 0, 640)]
        four = [job("build", 10, 310), *(job(f"shard {i}/4", 330, 500 + i * 10) for i in (1, 2, 4)),
                job("shard 3/4", 330, 610), job("checks", 0, 200)]
        eight = [job("build", 10, 310), *(job(f"shard {i}/8", 330, 610 if i == 5 else 500 + i) for i in range(1, 9)),
                 job("checks", 0, 200)]
        late = [job("shard 8/8", 309, 610) if "shard 8/" in row["name"] else row for row in eight]
        crossed = [job("shard 8/4", 330, 540) if "shard 8/" in row["name"] else row for row in eight]
        early = [job("shard 3/4", 309, 610) if "3/4" in row["name"] else row for row in four]
        mixed = [job("shard 4/2", 330, 540) if "4/4" in row["name"] else row for row in four]
        for runs, p50, reason in (([four, four], 600, None), ([early, four, four], 600, "before the archive"),
                                  ([four[:-2] + four[-1:], four, four], 600, "Incomplete or mixed"),
                                  ([mixed, four, four], 600, "Incomplete or mixed"),
                                  ([eight, four], 600, None), ([late, eight, eight], 600, "before the archive"),
                                  ([eight[:-2] + eight[-1:], eight, four], 600, "Incomplete or mixed"),
                                  ([crossed, eight, eight], 600, "Incomplete or mixed")):
            rows = [self.run_row(number, self.cutoff) for number in range(1, len(runs) + 1)]
            with self.subTest(reason=reason), patch("collect_ci.SAMPLE_SIZE", 2), \
                    patch("collect_ci.gh_json", side_effect=runs):
                values, details = collect_windows_rust_jobs(rows, self.cutoff)
                self.assertEqual(values["ci_windows_rust_job_p50_s"], p50)
                self.assertEqual([reason in row["reason"] for row in details["missing_job_observations"]],
                                 [True] if reason else [])
        rows = [self.run_row(number, self.cutoff) for number in range(1, 4)]
        with (
            patch("collect_ci.SAMPLE_SIZE", 2),
            patch("collect_ci.gh_json", side_effect=[bad, slow_checks, base]),
        ):
            values, details = collect_windows_rust_jobs(rows, self.cutoff)
        self.assertEqual(values["ci_windows_rust_job_p50_s"], 610)
        self.assertEqual(values["ci_windows_rust_job_p90_s"], 640)
        self.assertEqual(details["sample_run_ids"], [2, 1])
        self.assertIn("before the archive", details["missing_job_observations"][0]["reason"])

    def test_missing_anchor_or_seed_is_rejected(self):
        rows = [self.run_row(n, self.cutoff) for n in range(30, 10, -1)]
        with patch("collect_ci.gh_json", return_value=rows):
            for sha in ("sha-42", "sha-30"):
                with self.subTest(sha=sha), self.assertRaisesRegex(ValueError, "revision or a completed pre-window"):
                    collect_ci(sha, self.cutoff)

    def test_anchor_must_be_completed_as_of_cutoff(self):
        rows = [
            self.run_row(30, self.cutoff + timedelta(seconds=1)),
            self.run_row(29, self.cutoff - timedelta(days=8)),
        ]
        with patch("collect_ci.gh_json", return_value=rows):
            with self.assertRaisesRegex(ValueError, "no completed CI attempt"):
                collect_ci("sha-30", self.cutoff)

    def test_incomplete_history_does_not_supply_zero(self):
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            ci_metrics([], datetime.now(timezone.utc))


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.reference = {
            name: metric((unit, direction, 0.3, source), 10.1, "base")
            for name, (unit, direction, _, source) in GUARDED.items()
        }
        self.observed = {name: dict(row) for name, row in self.reference.items()}

    def test_snapshot_loader_rejects_large_wrong_version_and_invalid_metrics(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch).resolve() / "snapshot.json"
            with self.assertRaisesRegex(ValueError, "regular file"):
                load_snapshot(path.parent)
            fixtures = (
                (b" " * 65537, "64 KiB"),
                (b'{"schema_version": 2, "metrics": {}}', "schema version"),
                (b'{"schema_version": true, "metrics": {}}', "schema version"),
                (b'{"schema_version": 1, "metrics": {"invalid": []}}', "metric ID"),
            )
            for data, message in fixtures:
                with self.subTest(message=message):
                    path.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, message):
                        load_snapshot(path)

    def test_snapshot_marks_ci_metrics_unmeasured_when_main_history_is_unavailable(self):
        reason = "CI history lacks the requested main revision or a completed pre-window run"
        with patch("ratchet.collect_ci", side_effect=ValueError(reason)), \
             patch("ratchet.static_metrics", return_value={}):
            result = snapshot(Path.cwd(), "base-sha", datetime(2026, 11, 29, tzinfo=timezone.utc))
        for name in ("ci_wall_p50_s", "ci_wall_p90_s", "ci_windows_rust_job_p50_s",
                     "ci_windows_rust_job_p90_s", "ci_windows_rust_job_cancels", "main_red_minutes_per_week",
                     WINDOWS_SKIP_METRIC):
            self.assertEqual(result["metrics"][name]["status"], "unmeasured")
            self.assertEqual(result["metrics"][name]["reason"], reason)

    def test_snapshot_completes_with_unusable_windows_job_timestamp(self):
        reason = "Insufficient started Windows Rust job timing samples"
        values = {
            "ci_wall_p50_s": 700, "ci_wall_p90_s": 1200, "main_red_minutes_per_week": 0,
        }
        details = {
            "ci_wall_p50_s": {"sample_run_ids": []},
            "ci_wall_p90_s": {"sample_run_ids_from": "ci_wall_p50_s"},
            "main_red_minutes_per_week": {"ignored_runner_interruptions": []},
            WINDOWS_SKIP_METRIC: {"reason": "No production nextest report"},
            **{name: {"reason": reason, "missing_job_observations": [
                {"run_id": 42, "reason": "invalid job timestamps or duration"},
            ]} for name in ("ci_windows_rust_job_p50_s", "ci_windows_rust_job_p90_s", "ci_windows_rust_job_cancels")},
        }
        with patch("ratchet.collect_ci", return_value=(values, details)), \
             patch("ratchet.static_metrics", return_value={}):
            result = snapshot(Path.cwd(), "base-sha", datetime(2026, 11, 29, tzinfo=timezone.utc))
        for name in ("ci_windows_rust_job_p50_s", "ci_windows_rust_job_p90_s", "ci_windows_rust_job_cancels"):
            self.assertEqual(result["metrics"][name]["status"], "unmeasured")
            self.assertEqual(result["metrics"][name]["reason"], reason)

    def test_snapshot_keeps_fewer_than_twenty_windows_jobs_unmeasured_with_details(self):
        cutoff = datetime(2026, 11, 29, tzinfo=timezone.utc)

        def run(number, end):
            return {
                "id": number, "run_number": number, "run_attempt": 1, "head_sha": f"sha-{number}",
                "status": "completed", "conclusion": "success",
                "run_started_at": (end - timedelta(minutes=2)).isoformat(), "updated_at": end.isoformat(),
            }

        def api(endpoint, _projection):
            if endpoint.endswith("page=1"):
                return [run(number, cutoff) for number in range(130, 30, -1)]
            if endpoint.endswith("page=2"):
                return [run(number, cutoff) for number in range(30, 10, -1)] + [
                    run(10, cutoff - timedelta(days=8)),
                ]
            if endpoint.endswith("/attempts/1/jobs?per_page=100"):
                run_id = int(endpoint.split("/")[1])
                if run_id == 11:
                    return [{"name": "rust (windows-latest)", "conclusion": "cancelled", "runner_id": 4,
                             "started_at": "malformed", "completed_at": "malformed", "steps": []}]
                if run_id == 10:
                    return [{"name": "rust (windows-latest)", "conclusion": "cancelled", "runner_id": None,
                             "started_at": cutoff.isoformat(), "completed_at": cutoff.isoformat(), "steps": []}]
                return [{"name": "rust (windows-latest)", "conclusion": "success", "runner_id": 5,
                         "started_at": cutoff.isoformat(), "completed_at": (cutoff + timedelta(seconds=700)).isoformat(),
                         "steps": []}]
            self.fail(f"Unexpected endpoint {endpoint}")

        with (
            patch("collect_ci.gh_json", side_effect=api),
            patch("collect_ci.collect_windows_skips", return_value=(None, {"reason": "No production nextest report"})),
            patch("ratchet.static_metrics", return_value={}),
        ):
            result = snapshot(Path.cwd(), "sha-30", cutoff)
        row = result["metrics"]["ci_windows_rust_job_p90_s"]
        self.assertEqual(row["status"], "unmeasured")
        self.assertEqual(row["reason"], "Insufficient started Windows Rust job timing samples")
        self.assertEqual(len(row["details"]["sample_run_ids"]), 19)
        self.assertIn({"run_id": 11, "reason": "invalid start timestamp; job excluded as not started"},
                      row["details"]["missing_job_observations"])
        self.assertEqual(result["metrics"]["ci_windows_rust_job_cancels"]["status"], "unmeasured")

    def test_zero_runner_id_never_started_job_does_not_displace_windows_sample(self):
        cutoff = datetime(2026, 11, 29, tzinfo=timezone.utc)
        start = cutoff - timedelta(minutes=3)
        end = cutoff - timedelta(minutes=1)
        old = cutoff - timedelta(days=8)

        def job(**fields):
            return {
                "name": "rust (windows-latest)",
                "conclusion": "success",
                "runner_id": 42,
                "started_at": start.isoformat(),
                "completed_at": end.isoformat(),
                **fields,
            }

        def api(endpoint, _projection):
            if endpoint.endswith("page=1"):
                return [{
                    "id": number,
                    "run_number": number,
                    "run_attempt": 1,
                    "head_sha": f"sha-{number}",
                    "status": "completed",
                    "conclusion": "success",
                    "run_started_at": ((old if number == 1 else end) - timedelta(minutes=2)).isoformat(),
                    "updated_at": (old if number == 1 else end).isoformat(),
                } for number in range(21, 0, -1)]
            if not endpoint.endswith("/attempts/1/jobs?per_page=100"):
                self.fail(endpoint)
            run_id = int(endpoint.split("/")[1])
            if run_id == 21:
                return [job(
                    conclusion="cancelled",
                    runner_id=0,
                    completed_at=(start + timedelta(seconds=1)).isoformat(),
                    steps=[],
                )]
            duration = 1206 if run_id <= 3 else 700
            historical_end = old if run_id == 1 else end
            return [job(
                started_at=(historical_end - timedelta(seconds=duration)).isoformat(),
                completed_at=historical_end.isoformat(),
                steps=[],
            )]

        with (
            patch("collect_ci.gh_json", side_effect=api),
            patch("collect_ci.collect_windows_skips", return_value=(232, {"samples": []})),
            patch("ratchet.static_metrics", return_value={}),
        ):
            metrics = snapshot(Path.cwd(), "sha-21", cutoff)["metrics"]
        sample = metrics["ci_windows_rust_job_p50_s"]["details"]["sample_run_ids"]
        self.assertEqual(sample, list(range(20, 0, -1)))
        self.assertNotIn(21, sample)
        self.assertEqual(metrics["ci_windows_rust_job_p90_s"]["value"], 1206)
        self.assertEqual(metrics["ci_windows_rust_job_cancels"]["value"], 0)
        self.assertEqual(metrics[WINDOWS_SKIP_METRIC]["value"], 232)
        self.assertEqual(metrics[WINDOWS_SKIP_METRIC]["noise_band"], 0)

    def test_collect_static_uses_the_requested_checkout_revision(self):
        revision = "a" * 40
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            with (
                patch("sys.argv", ["ratchet.py", "collect-static", "--root", str(root)]),
                patch("ratchet.command", side_effect=[revision.encode(), b""]),
                patch("ratchet.static_metrics", return_value=self.observed) as measure,
                redirect_stdout(output),
            ):
                self.assertEqual(main(), 0)
                measure.assert_called_once_with(root, revision)
        self.assertEqual(json.loads(output.getvalue()), {
            "schema_version": 1, "metrics": self.observed,
        })

    def test_check_cli_compares_explicit_root_with_exact_base_snapshot(self):
        base, head = "a" * 40, "b" * 40
        for row in self.reference.values():
            row["measured_at_commit"] = base
        self.observed["known_issue_weight"]["details"] = {"defaulted": 2}
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            (root / "docs").mkdir()
            (root / "docs/ROADMAP.md").write_text("## Known issues / later release\n", encoding="utf-8")
            path = root / "snapshot.json"
            path.write_text(json.dumps({"schema_version": 1, "metrics": self.reference}), encoding="utf-8")
            args = ["ratchet.py", "check", "--root", str(root), "--base-root", str(root),
                    "--baseline", str(path), "--base-sha", base]
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch("sys.argv", args),
                patch("ratchet.command", side_effect=[
                    head.encode(), b"", base.encode(), b"",
                    head.encode(), b"", base.encode(), b"",
                    head.encode(), b"", base.encode(), b"",
                    head.encode(), b"", head.encode(), b"",
                ]),
                patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}),
                patch("ratchet.static_metrics", return_value=self.observed) as measure,
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                self.assertEqual(main(), 0)
                measure.assert_called_once_with(root, head)
                self.observed["unsafe_blocks"]["value"] = 11
                self.assertEqual(main(), 1)
                self.reference["unsafe_blocks"]["measured_at_commit"] = head
                path.write_text(json.dumps({"schema_version": 1, "metrics": self.reference}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "unsafe_blocks does not match"):
                    main()
                with self.assertRaisesRegex(ValueError, "Base checkout does not match"):
                    main()
                self.assertEqual(measure.call_count, 2)
            self.assertIn("unsafe_blocks: 10.1 -> 11", output.getvalue())
            self.assertIn("Ratchet regressions: unsafe_blocks", errors.getvalue())

    def test_known_issue_check_uses_the_entry_changes_and_writes_the_job_summary(self):
        cases = (
            ("", "- **New issue.** P1\n", 0, "Newly recorded (1)", "New issue. (P1)"),
            ("- **Issue.**\n", "- **Fixed: Issue.** Evidence.\n", 0, "Closed (1)", "marked fixed"),
            ("- **Fixed in #7 (`123abcd`): Issue.**\n", "- **Issue.**\n", 1, "Reopened (1)", "Issue. (P3)"),
            ("- **[P3] Issue.**\n- **Other.** P1\n", "- **[P2] Issue.**\n- **Fixed: Other.**\n",
             1, "Severity raised (1)", "Issue. (P3 -&gt; P2)"),
            ("- **Issue.** P2\n", "- **Issue.** P3\n", 0, "Severity lowered (1)", "Issue. (P2 -&gt; P3)"),
            ("- **Old issue.**\n", "- **New title.**\n", 0, "Newly recorded (1)", "Old issue. (entry removed, was P3)"),
            ("- **Fixed: Old issue.**\n", "- **Fixed: New title.**\n", 1, "Fixed record removed (1)", "Old issue."),
            ("", "- **<img src=x> `&`.**\n", 0, "Newly recorded (1)", "&lt;img src=x&gt; `&amp;`. (P3)"),
        )
        base, head = "a" * 40, "b" * 40
        for row in self.reference.values():
            row["measured_at_commit"] = base
        self.observed["known_issue_weight"]["details"] = {"defaulted": 0}
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            base_root, head_root = root / "base", root / "head"
            for checkout in (base_root, head_root):
                (checkout / "docs").mkdir(parents=True)
            path = root / "snapshot.json"
            summary = root / "summary.md"
            # The workflow imports the base collector and uses its default base root.
            args = ["ratchet.py", "check", "--root", str(head_root), "--baseline", str(path), "--base-sha", base]
            heading = "## Known issues / later release\n"
            for before, after, status, label, detail in cases:
                with self.subTest(before=before, after=after):
                    (base_root / "docs/ROADMAP.md").write_text(heading + before, encoding="utf-8")
                    (head_root / "docs/ROADMAP.md").write_text(heading + after, encoding="utf-8")
                    self.reference["known_issue_weight"]["value"] = known_issues(heading + before)["value"]
                    self.observed["known_issue_weight"]["value"] = known_issues(heading + after)["value"]
                    path.write_text(json.dumps({"schema_version": 1, "metrics": self.reference}), encoding="utf-8")
                    summary.write_text("", encoding="utf-8")
                    errors = io.StringIO()
                    with (
                        patch("sys.argv", args),
                        patch("ratchet.ROOT", base_root),
                        patch("ratchet.command", side_effect=[head.encode(), b"", base.encode(), b""]),
                        patch("ratchet.static_metrics", return_value=self.observed),
                        patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                        redirect_stdout(io.StringIO()),
                        redirect_stderr(errors),
                    ):
                        self.assertEqual(main(), status)
                    report = summary.read_text(encoding="utf-8")
                    self.assertIn(label, report)
                    self.assertIn(detail, report)
                    self.assertEqual("known_issue_entries" in errors.getvalue(), bool(status))

    def test_regression_beyond_band_fails(self):
        self.observed["unsafe_blocks"]["value"] = 10.41
        self.assertEqual(compare(self.reference, self.observed), ["unsafe_blocks"])

    def test_within_band_and_exact_boundary_pass(self):
        self.observed["unsafe_blocks"]["value"] = 10.4
        self.observed["known_issue_weight"]["value"] = 11
        self.assertEqual(compare(self.reference, self.observed), [])

    def test_improvement_passes(self):
        self.observed["unsafe_blocks"]["value"] = 9
        self.assertEqual(compare(self.reference, self.observed), [])

    def test_guard_needs_a_measured_value(self):
        self.observed["unsafe_blocks"]["status"] = "unmeasured"
        with self.assertRaisesRegex(ValueError, "unsafe_blocks"):
            compare(self.reference, self.observed)

    def test_fitness_weights_both_directions_and_ignores_unmeasured(self):
        def measured(value, direction, weight=1):
            return {**metric(("units", direction, 0, "fixture"), value, "base"), "weight": weight}

        unmeasured = metric(("units", "higher", None, "fixture"), reason="pending")
        reference = {
            "down": measured(10, "lower", 2),
            "up_from_zero": measured(0, "higher", 3),
            "debt": measured(4, "lower"),
            "pending_reference": unmeasured,
            "pending_observation": measured(100, "higher"),
        }
        observed = {
            "down": measured(5, "lower"),
            "up_from_zero": measured(2, "higher"),
            "debt": measured(5, "lower"),
            "pending_reference": measured(900, "higher"),
            "pending_observation": unmeasured,
        }
        self.assertEqual(fitness(reference, observed), 6.75)

    def test_check_does_not_judge_rows_with_different_definitions(self):
        self.observed["unsafe_blocks"]["value"] = 50
        for row, toolchain in ((self.reference, "1.95.0"), (self.observed, "1.96.0")):
            row["unsafe_blocks"]["details"] = {"toolchain": toolchain}
        with patch.dict(ratchet.DEFINITIONS, {"unsafe_blocks": ("toolchain",)}):
            self.assertEqual(compare(self.reference, self.observed), [])
            self.assertEqual(excluded(self.reference, self.observed, GUARDED),
                             {"unsafe_blocks": "toolchain differs"})
            self.observed["unsafe_blocks"]["details"] = {"toolchain": "1.95.0"}
            self.assertEqual(compare(self.reference, self.observed), ["unsafe_blocks"])
            self.assertEqual(excluded(self.reference, self.observed, GUARDED), {})


class MutationFitnessTests(unittest.TestCase):
    """A mutation score only compares with a score of the same scope, tool and command."""

    def setUp(self):
        self.base = metric(ratchet.MUTATION, 86.96, COMMIT, details={
            "scope": "vm-policy", "package": "arxd", "files": ["crates/arxd/src/vm/policy.rs"],
            "tests": ["vm_policy"], "platform": PLATFORM, "cargo_mutants_version": CARGO_MUTANTS_VERSION,
            "command": canonical_command("vm-policy"), "total": 47, "caught": 40, "missed": 6,
        })

    def candidate(self, value=100.0, **changes):
        row = json.loads(json.dumps(self.base))
        row["value"] = value
        row["details"].update(changes)
        return row

    def test_same_definition_counts_as_improvement_or_regression(self):
        reference = {"mutation_score": self.base}
        self.assertAlmostEqual(fitness(reference, {"mutation_score": self.candidate(100.0)}), 13.04 / 86.96)
        self.assertLess(fitness(reference, {"mutation_score": self.candidate(80.0)}), 0)
        self.assertEqual(excluded(reference, {"mutation_score": self.candidate()}), {})

    def test_different_scope_tool_or_command_is_incomparable(self):
        reference = {"mutation_score": self.base}
        cases = {
            "scope": {"scope": "whole-core"},
            "files": {"files": ["crates/arxd/src/vm/other.rs"]},
            "tests": {"tests": ["other_target"]},
            "cargo_mutants_version": {"cargo_mutants_version": "27.2.0"},
            "command": {"command": "cargo mutants --in-place"},
            "platform": {"platform": "x86_64-unknown-linux-gnu"},
        }
        for key, changes in cases.items():
            for value in (100.0, 10.0):
                with self.subTest(key=key, value=value):
                    observed = {"mutation_score": self.candidate(value, **changes)}
                    self.assertEqual(fitness(reference, observed), 0.0)
                    self.assertEqual(excluded(reference, observed), {"mutation_score": f"{key} differs"})
        observed = self.candidate()
        del observed["details"]["command"]
        self.assertEqual(fitness(reference, {"mutation_score": observed}), 0.0)
        self.assertEqual(excluded(reference, {"mutation_score": observed}),
                         {"mutation_score": "command is not recorded"})

    def test_fitness_cli_reports_the_excluded_metric(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            paths = []
            for name, row in (("base", self.base), ("candidate", self.candidate(scope="whole-core"))):
                paths.append(root / f"{name}.json")
                paths[-1].write_text(json.dumps({"schema_version": 1, "metrics": {"mutation_score": row}}),
                                     encoding="utf-8")
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch("sys.argv", ["ratchet.py", "fitness", *map(str, paths)]),
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                self.assertEqual(main(), 0)
        self.assertEqual(output.getvalue(), "0.0\n")
        self.assertEqual(errors.getvalue(),
                         "mutation_score: incomparable (scope differs); excluded from fitness\n")


COMMIT = "72cf3efa60af8295a551e0270dc9a04cd39ddfa1"
PLATFORM = "x86_64-pc-windows-msvc"


POLICY = "crates/arxd/src/vm/policy.rs"


def mutant(label, file=POLICY):
    return f"{file}:{label}"


def listing(*labels, file=POLICY, package="arxd"):
    """A `cargo mutants --list --json` document."""
    return [{"name": mutant(label, file), "file": file, "package": package, "genre": "BinaryOperator"}
            for label in labels]


def phases(summary, *, target="vm_policy", package="--package=arxd@0.1.0"):
    """The phase_results cargo-mutants 27.1.0 records for one outcome of this scope."""
    cargo = "C:\\Users\\x\\.rustup\\toolchains\\1.95.0-x86_64-pc-windows-msvc\\bin\\cargo.exe"
    build = {"phase": "Build", "argv": [cargo, "test", "--no-run", "--verbose", package, "--locked",
                                        "--test", target]}
    test = {"phase": "Test", "argv": [cargo, "test", "--verbose", package, "--locked", "--test", target]}
    if summary == "Unviable":
        return [{**build, "process_status": {"Failure": 101}}]
    tested = {"CaughtMutant": {"Failure": 101}, "Failure": {"Failure": 101}, "Timeout": "Timeout"}
    return [{**build, "process_status": "Success"},
            {**test, "process_status": tested.get(summary, "Success")}]


def outcomes(*rows, baseline="Success", file=POLICY, target="vm_policy", **overrides):
    """A cargo-mutants outcomes.json document with consistent totals."""
    keys = {"CaughtMutant": "caught", "MissedMutant": "missed", "Timeout": "timeout", "Unviable": "unviable"}
    document = {
        "outcomes": [{"scenario": "Baseline", "summary": baseline, "phase_results": phases(baseline)}] + [
            {"scenario": {"Mutant": {"name": mutant(label, file), "package": "arxd", "file": file}},
             "summary": summary, "phase_results": phases(summary, target=target)}
            for label, summary in rows
        ],
        "total_mutants": len(rows), "success": 0,
        "end_time": "2026-11-29T12:00:00Z", "cargo_mutants_version": CARGO_MUTANTS_VERSION,
        **{key: sum(summary == outcome for _, summary in rows) for outcome, key in keys.items()},
    }
    document.update(overrides)
    return document


SECURITY = "crates/arxd/src/security.rs"
# A library-judged scope fixture; the real definitions live in SCOPES.
LIB_SCOPE = {"package": "arxd", "files": [SECURITY], "tests": [], "lib_tests": "security::tests::",
             "covers": "fixture", "shards": 3}


SECURITY_TESTS = ("security::tests::dpapi_scope_accepts_only_user_scope_version_one_blobs",
                  "security::tests::windows::private_admits_only_the_current_user_system_and_administrators")


def lib_log(*passed, ignored=(), running=None, reported=None, test_filter="security::tests::"):
    """A cargo-mutants 27.1.0 baseline.log of `cargo test --lib <filter>`, shaped like a real one."""
    cases = [f"test {name} ... ok" for name in passed] + [f"test {name} ... ignored" for name in ignored]
    total = len(cases) if running is None else running
    lines = [
        "", "*** baseline", "",
        "*** cargo test --no-run --verbose --package=arxd@0.1.0 --locked --lib",
        "   Compiling arxd v0.1.0 (D:\\a\\arxcovo\\arxcovo)",
        "    Finished `test` profile [unoptimized] target(s) in 412.10s",
        "", "*** result: Success", "",
        f"*** cargo test --verbose --package=arxd@0.1.0 --locked --lib {test_filter}",
        "    Finished `test` profile [unoptimized] target(s) in 0.42s",
        f"     Running `D:\\a\\target\\debug\\deps\\arxd-0123456789abcdef.exe {test_filter}`",
        "", f"running {total} test{'' if total == 1 else 's'}", *cases, "",
        f"test result: ok. {len(passed) if reported is None else reported} passed; 0 failed; {len(ignored)} ignored; 0 measured; 2055 filtered out; "
        "finished in 0.01s", "", "", "*** result: Success", "",
    ]
    return "\n".join(lines).encode()


def lib_outcomes(*rows, file=SECURITY):
    """outcomes.json whose phases ran `cargo test -p arxd --lib` and filtered the Test phase."""
    document = outcomes(*rows, file=file)
    for outcome in document["outcomes"]:
        for result in outcome["phase_results"]:
            argv = result["argv"]
            del argv[argv.index("--test"):]
            argv.append("--lib")
            if result["phase"] == "Test":
                argv.append("security::tests::")
    return document


LABELS = ("3:30: replace * with +", "75:13: replace || with &&", "75:36: replace > with >=",
          "76:44: replace > with >=", "81:9: replace disk -> u64 with 0", "93:39: replace > with >=",
          "96:35: replace > with >=")


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.listed = listing(*LABELS)
        # Two shards of seven mutants: cargo-mutants slices them 4 + 3.
        self.shards = [
            ("0/2", outcomes((LABELS[0], "CaughtMutant"), (LABELS[1], "MissedMutant"),
                             (LABELS[2], "Timeout"), (LABELS[3], "CaughtMutant"))),
            ("1/2", outcomes((LABELS[4], "Unviable"), (LABELS[5], "CaughtMutant"),
                             (LABELS[6], "MissedMutant"))),
        ]

    def summary(self, shards=None, lists=None):
        return summarize("vm-policy", self.shards if shards is None else shards,
                         [self.listed] * 2 if lists is None else lists, commit=COMMIT, platform=PLATFORM)

    def test_command_scopes_build_and_test_to_the_declared_targets(self):
        argv = mutants_argv("vm-policy", "D:/out", jobs=2, shard="1/4")
        self.assertEqual(argv[:4], ["cargo", "mutants", "--no-shuffle", "-j"])
        self.assertEqual(argv[argv.index("--file") + 1], "crates/arxd/src/vm/policy.rs")
        self.assertEqual(argv[argv.index("--shard") + 1], "1/4")
        # Trailing `--` arguments reach only the test phase; the build would compile every target.
        self.assertNotIn("--", argv)
        self.assertEqual(argv[-3:], ["--cargo-arg=--locked", "--cargo-arg=--test", "--cargo-arg=vm_policy"])
        self.assertNotIn("-j", canonical_command("vm-policy"))
        self.assertEqual(list_argv("vm-policy"), [
            "cargo", "mutants", "--list", "--json", "--no-shuffle", "--test-package", "arxd",
            "--file", "crates/arxd/src/vm/policy.rs",
        ])
        for shard in ("4/4", "-1/4", "01/4", "0/0", "0/33", "1", "1/4/5"):
            with self.subTest(shard=shard), self.assertRaisesRegex(ValueError, "Shard"):
                mutants_argv("vm-policy", "out", shard=shard)
        with self.assertRaisesRegex(ValueError, "jobs"):
            mutants_argv("vm-policy", "out", jobs=0)
        with self.assertRaisesRegex(ValueError, "Unknown mutation scope"):
            mutants_argv("whole-core", "out")

    def test_public_egress_scope_excludes_only_its_inactive_platform_lines(self):
        path = "crates/arxd/src/vm/public_egress.rs"
        argv = mutants_argv("public-egress", "out", shard="3/12")
        exclude = argv[argv.index("--exclude-re") + 1]
        # The sweep and the unsharded listing share the filter, so shard slices line up.
        self.assertEqual(argv[argv.index("--file"):argv.index("--file") + 4], ["--file", path, "--exclude-re", exclude])
        self.assertEqual(list_argv("public-egress")[-4:], ["--file", path, "--exclude-re", exclude])
        self.assertEqual(argv[-5:], ["--cargo-arg=--locked", "--cargo-arg=--test", "--cargo-arg=vm_public_egress",
                                     "--cargo-arg=--test", "--cargo-arg=vm_public_egress_policy"])
        self.assertIn(f"--exclude-re {exclude}", canonical_command("public-egress"))
        self.assertNotIn("--exclude-re", mutants_argv("vm-policy", "out"))
        # Names as `cargo mutants --list` 27.1.0 prints them: the Unix and the
        # Windows variant of one function differ only in their line.
        pattern = re.compile(exclude)
        for name in (f"{path}:1532:9: replace custody::private -> Result<()> with Ok(())",
                     f"{path}:1535:58: replace & with | in custody::private",
                     f"{path}:1477:70: replace | with & in custody::read_only"):
            with self.subTest(excluded=name):
                self.assertTrue(pattern.search(name))
        for name in (f"{path}:1548:9: replace custody::private -> Result<()> with Ok(())",
                     f"{path}:1511:45: replace | with & in custody::directory",
                     f"{path}:1636:9: replace custody::directory_identity -> Result<FileIdentity> "
                     "with Ok(Default::default())",
                     f"{path}:1667:9: replace custody::identity -> Result<FileIdentity> with Ok(Default::default())",
                     f"{path}:14770:9: replace Held::verify -> Result<(), HeldError> with Ok(())",
                     f"crates/arxd/src/vm/other.rs:1477:9: replace f -> bool with true"):
            with self.subTest(kept=name):
                self.assertFalse(pattern.search(name))

    def test_compose_backup_custody_scope_filters_both_run_and_recorded_mutants(self):
        scope = "compose-backup-custody"
        managed, owner = SCOPES[scope]["files"]
        inventory = list_argv(scope)
        argv = mutants_argv(scope, "out", shard=f"0/{SCOPES[scope]['shards']}")
        self.assertEqual(inventory[inventory.index("--file"):], argv[argv.index("--file"):argv.index("--shard")])
        self.assertIn("--cargo-test-arg=vm::compose_backup::", argv)

        admitted = [
            {"package": "arxd", "file": file, "name": f"{file}:{label}"}
            for file, label in [
                (managed, "973:5: replace check_no_reparse -> Result<()> with Ok(())"),
                (managed, "659:9: replace <impl BackupHold for LocalBackupHold>::finish_committed with ()"),
                (managed, "733:23: replace && with || in <impl BackupCustody for ManagedBackupDir>::cleanup_partial_staging"),
                (managed, "889:14: replace == with != in verify_held_staging"),
                (owner, "54:19: replace match guard list == \"--list\" with true in parse"),
                (owner, "229:12: delete ! in retire"),
            ]
        ]
        self.assertEqual(collect_mutants.read_mutant_list(scope, admitted), [row["name"] for row in admitted])
        for file, label in [
            (managed, "90:9: replace BackupOpStatus::parse -> rusqlite::Result<Self> with Ok(Default::default())"),
            (owner, "302:38: replace | with & in open_at"),
            (owner, "109:21: delete match arm (_, _, Some(_), _) in run"),
        ]:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "outside scope"):
                record = {"package": "arxd", "file": file, "name": f"{file}:{label}"}
                collect_mutants.read_mutant_list(scope, [record])

    def test_compose_custody_platform_variants_run_on_their_native_hosts(self):
        windows = "compose-backup-custody"
        unix = "compose-backup-custody-unix"
        managed, owner = SCOPES[windows]["files"]
        cases = [
            (windows, unix, managed, "1100:70: replace != with == in remove_verified"),
            (windows, unix, owner, "315:36: replace == with != in absent"),
            (unix, windows, managed, "1157:13: replace && with || in remove_verified"),
            (unix, windows, owner, "302:19: replace | with & in open_at"),
            (unix, windows, owner, "334:11: replace == with != in absent::missing"),
        ]
        for admitted, refused, file, label in cases:
            with self.subTest(label=label):
                row = {"package": "arxd", "file": file, "name": f"{file}:{label}"}
                self.assertEqual(collect_mutants.read_mutant_list(admitted, [row]), [row["name"]])
                with self.assertRaisesRegex(ValueError, "outside scope"):
                    collect_mutants.read_mutant_list(refused, [row])
        for name, runner, target in [(windows, "windows-latest", PLATFORM),
                                     (unix, "ubuntu-24.04", "x86_64-unknown-linux-gnu")]:
            plan = matrix(name)
            self.assertEqual({row["runner"] for row in plan["shards"]["include"]}, {runner})
            self.assertEqual(plan["scopes"]["include"][0]["platform"], target)

    def test_both_compose_custody_scopes_admit_the_driver_write_gates(self):
        for scope in ("compose-backup-custody", "compose-backup-custody-unix"):
            path = SCOPES[scope]["files"][0]
            for label in (
                "1429:16: delete ! in BackupHost::drive",
                "1471:44: delete ! in BackupHost::drive",
                "177:28: replace > with >= in BackupIntent::rejects_extent",
            ):
                with self.subTest(scope=scope, label=label):
                    name = f"{path}:{label}"
                    record = {"package": "arxd", "file": path, "name": name}
                    self.assertEqual(collect_mutants.read_mutant_list(scope, [record]), [name])
            deadline = f"{path}:1437:43: replace + with - in BackupHost::drive"
            with self.assertRaisesRegex(ValueError, "outside scope"):
                collect_mutants.read_mutant_list(scope, [{"package": "arxd", "file": path, "name": deadline}])

    def test_linux_cargo_quotes_the_libtest_filter_in_its_status_line(self):
        scope = SCOPES["compose-backup-custody-unix"]
        passed = "vm::compose_backup::tests::custody_fixture"
        log = lib_log(passed, test_filter=scope["lib_tests"])
        windows_status = b"`D:\\a\\target\\debug\\deps\\arxd-0123456789abcdef.exe vm::compose_backup::`"
        linux_status = b"`/tmp/mutants/target/debug/deps/arxd-0123456789abcdef 'vm::compose_backup::'`"
        self.assertEqual(baseline_tests(scope, log.replace(windows_status, linux_status)), [passed])
        for bad in (linux_status.replace(b"::'`", b"::`"),
                    linux_status.replace(b" 'vm", b" vm"),
                    linux_status.replace(b"::'`", b"::' --ignored`")):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "exactly one passing"):
                baseline_tests(scope, log.replace(windows_status, bad))

    def test_compose_custody_refuses_source_changes_under_either_platform_range(self):
        windows = "compose-backup-custody"
        unix = "compose-backup-custody-unix"
        paths = SCOPES[windows]["files"]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for path in paths:
                fixture = root / path
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.write_bytes((ROOT / path).read_bytes())
            for path in paths:
                fixture = root / path
                original = fixture.read_bytes()
                fixture.write_bytes(b"\n" + original)
                for scope in (windows, unix):
                    with self.subTest(path=path, scope=scope), self.assertRaisesRegex(ValueError, "re-review platform ranges"):
                        matrix(scope, root=root)
                fixture.write_bytes(original)

    def test_vault_files_fence_excludes_unix_lines_and_pins_source(self):
        scope = "vault-files-fence"
        (path,) = SCOPES[scope]["files"]
        check_inactive(SCOPES[scope])
        self.assertEqual(pin_report(SCOPES[scope]), [f"{path}: file sha256 {SCOPES[scope]['source_pins'][path]} pinned"])
        admitted = [
            {"package": "arxd", "file": path, "name": f"{path}:{label}"}
            for label in (
                "48:13: replace | with & in open_sqlite",
                "61:21: replace match guard err.kind() == std::io::ErrorKind::NotFound with true in check_file",
                "67:5: replace verify_path -> Result<()> with Ok(())",
                "76:5: replace options -> fs::OpenOptions with Default::default()",
                "92:41: replace | with & in options",
                "111:5: replace identity -> Result<(u64, u64)> with Ok((0, 0))",
                "138:41: replace << with >> in windows_identity",
                "145:5: replace sqlite_identity -> Result<(u64, u64)> with Ok((0, 0))",
            )
        ]
        self.assertEqual(collect_mutants.read_mutant_list(scope, admitted), [row["name"] for row in admitted])
        for label in (
            "83:44: replace | with & in options",
            "100:5: replace identity -> Result<(u64, u64)> with Ok((0, 0))",
            "203:41: replace << with >> in sqlite_identity",
            "204:48: replace | with & in sqlite_identity",
        ):
            with self.subTest(excluded=label), self.assertRaisesRegex(ValueError, "outside scope"):
                collect_mutants.read_mutant_list(scope, [{"package": "arxd", "file": path, "name": f"{path}:{label}"}])
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            fixture = root / path
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(b"\n" + (ROOT / path).read_bytes())
            with self.assertRaisesRegex(ValueError, "re-review platform ranges"):
                matrix(scope, root=root)

    def test_dashboard_session_fence_is_cross_platform_and_session_judged(self):
        scope = "dashboard-session-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/dashboard/session.rs"])
        self.assertEqual(judge(spec), ([], "dashboard::session::"))
        self.assertEqual(spec["shards"], 4)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/dashboard/session.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=dashboard::session::",
        )

    def test_cluster_enrollment_code_fence_is_cross_platform_and_enrollment_judged(self):
        scope = "cluster-enrollment-code-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/enrollment/code.rs"])
        self.assertEqual(judge(spec), ([], "cluster::enrollment::"))
        self.assertEqual(spec["shards"], 3)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/enrollment/code.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::enrollment::",
        )

    def test_cluster_enrollment_transfer_fence_is_cross_platform_and_transfer_judged(self):
        scope = "cluster-enrollment-transfer-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/enrollment/transfer.rs"])
        self.assertEqual(judge(spec), ([], "cluster::enrollment::transfer::"))
        self.assertEqual(spec["shards"], 5)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/enrollment/transfer.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::enrollment::transfer::",
        )

    def test_cluster_enrollment_registry_fence_is_cross_platform_and_enrollment_judged(self):
        scope = "cluster-enrollment-registry-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/enrollment/registry.rs"])
        self.assertEqual(judge(spec), ([], "cluster::enrollment::"))
        self.assertEqual(spec["shards"], 3)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/enrollment/registry.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::enrollment::",
        )

    def test_cluster_enrollment_anchor_fence_is_cross_platform_and_anchor_judged(self):
        scope = "cluster-enrollment-anchor-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/enrollment/anchor.rs"])
        self.assertEqual(judge(spec), ([], "cluster::enrollment::anchor::"))
        self.assertEqual(spec["shards"], 3)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/enrollment/anchor.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::enrollment::anchor::",
        )

    def test_cluster_enrollment_codec_fence_is_cross_platform_and_enrollment_judged(self):
        scope = "cluster-enrollment-codec-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/enrollment/codec.rs"])
        self.assertEqual(judge(spec), ([], "cluster::enrollment::"))
        self.assertEqual(spec["shards"], 8)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/enrollment/codec.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::enrollment::",
        )

    def test_cluster_pki_verify_fence_is_cross_platform_and_pki_judged(self):
        scope = "cluster-pki-verify-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/pki/verify.rs"])
        self.assertEqual(judge(spec), ([], "cluster::pki::"))
        self.assertEqual(spec["shards"], 4)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/pki/verify.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::pki::",
        )

    def test_cluster_pki_ca_fence_is_cross_platform_and_pki_judged(self):
        scope = "cluster-pki-ca-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/pki/ca.rs"])
        self.assertEqual(judge(spec), ([], "cluster::pki::"))
        self.assertEqual(spec["shards"], 6)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/pki/ca.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::pki::",
        )

    def test_the_reviewed_source_keeps_every_exclusion_pinned(self):
        spec = SCOPES["public-egress"]
        (path,) = spec["files"]
        check_inactive(spec)
        self.assertEqual(inactive_lines(spec), [1477, 1500, 1532, 1535, 1620, 1625, 1652])
        report = pin_report(spec)
        self.assertEqual(len(report), 7)
        self.assertEqual(report[0], f"{path}: file sha256 {spec['file_sha256']} pinned")
        self.assertTrue(all(line.endswith(" pinned") for line in report), report)
        self.assertEqual(pin_report(SCOPES["vm-policy"]), [])
        check_inactive(SCOPES["vm-policy"])

    def test_windows_security_scope_excludes_only_its_unix_items(self):
        spec = SCOPES["windows-security"]
        path = "crates/arxd/src/security.rs"
        check_inactive(spec)
        self.assertEqual(inactive_lines(spec), [6, 11, 14])
        self.assertTrue(all(line.endswith(" pinned") for line in pin_report(spec)))
        self.assertEqual(len(matrix("windows-security")["shards"]["include"]), 6)
        argv = mutants_argv("windows-security", "out", shard="2/6")
        exclude = argv[argv.index("--exclude-re") + 1]
        self.assertEqual(exclude, r"^crates/arxd/src/security\.rs:(6|11|14):")
        self.assertEqual(argv[-3:], ["--cargo-arg=--locked", "--cargo-arg=--lib",
                                     "--cargo-test-arg=security::tests::"])
        self.assertEqual(list_argv("windows-security")[-4:], ["--file", path, "--exclude-re", exclude])
        pattern = re.compile(exclude)
        # Names as `cargo mutants --list` 27.1.0 prints them; the Unix and the
        # Windows `private` differ only in their line.
        for name in (f"{path}:6:5: replace private -> Result<()> with Ok(())",
                     f"{path}:11:5: replace private_metadata -> Result<()> with Ok(())",
                     f"{path}:14:24: replace & with | in private_metadata"):
            with self.subTest(excluded=name):
                self.assertTrue(pattern.search(name))
        for name in (f"{path}:118:5: replace private -> Result<()> with Ok(())",
                     f"{path}:187:40: replace == with != in private",
                     f"{path}:61:1: replace a with b",
                     "crates/arxd/src/security/tests.rs:6:5: replace a with b"):
            with self.subTest(kept=name):
                self.assertFalse(pattern.search(name))
        reviewed = (ROOT / path).read_bytes()
        rows = reviewed.split(b"\n")
        self.assertTrue(rows[11].strip().startswith(b"// SAFETY:"))
        active_windows_check = b"if EqualSid(sid, user) == 0"
        self.assertEqual(reviewed.count(active_windows_check), 1)

        def edited(line, old, new):
            changed = list(rows)
            self.assertIn(old, changed[line - 1])
            changed[line - 1] = changed[line - 1].replace(old, new, 1)
            return b"\n".join(changed)

        with tempfile.TemporaryDirectory() as root:
            target = Path(root, path)
            target.parent.mkdir(parents=True)
            target.write_bytes(reviewed)
            check_inactive(spec, root)
            for label, source in {
                "gate": edited(9, b"cfg(unix)", b"cfg(windows)"),
                "safety comment": edited(12, b"SAFETY:", b"SAFETY: }"),
                "excluded line": edited(14, b"0o077", b"0o070"),
                "active Windows code": reviewed.replace(active_windows_check, active_windows_check + b" ", 1),
                "line inserted above": b"\n".join([b"", *rows]),
            }.items():
                target.write_bytes(source)
                with self.subTest(label), self.assertRaisesRegex(ValueError, "re-review exclusions"):
                    check_inactive(spec, root)

    def test_reviewer_fixtures_and_any_byte_change_in_a_pinned_item_refuse(self):
        spec = SCOPES["public-egress"]
        (path,) = spec["files"]
        reviewed = (ROOT / path).read_bytes()
        rows = reviewed.split(b"\n")

        def replaced(first, last, lines):
            return b"\n".join([*rows[:first - 1], *(line.encode() for line in lines), *rows[last:]])

        def edited(line, old, new):
            changed = list(rows)
            self.assertIn(old, changed[line - 1])
            changed[line - 1] = changed[line - 1].replace(old, new, 1)
            return b"\n".join(changed)

        refused = {
            # Review 3 of #500: an inner attribute inside a macro token tree.
            "macro inner attribute": replaced(1474, 1478, [
                "macro_rules! ignore { ($($tokens:tt)*) => {} }",
                "ignore!(#![cfg(unix)]);",
                "pub fn shared(lhs: bool, rhs: bool) -> bool {",
                "    lhs || rhs",
                "}",
            ]),
            # Review 3 of #500: rustc decodes the escape to `windows`.
            "escaped cfg value": replaced(1474, 1478, [
                "",
                '#[cfg(target_os = "win\\u{64}ows")]',
                "pub fn shared(lhs: bool, rhs: bool) -> bool {",
                "    lhs || rhs",
                "}",
            ]),
            # Review 2 of #500: gate syntax spelled inside a block comment.
            "block comment": replaced(1474, 1478, [
                "/* #[cfg(unix)]",
                "{ */",
                "{",
                "    lhs || rhs",
                "}",
            ]),
            # Review c2900824: a same-line-count attribute on the enclosing module.
            "enclosing module attribute": edited(
                1457, b"pub(super) mod custody {", b"#[strip_cfg] pub(super) mod custody {"),
            "one byte in an excluded line": edited(1477, b"O_NONBLOCK", b"O_NONBLOCX"),
            "one byte in a gate": edited(1530, b"cfg(unix)", b"cfg(unis)"),
            "one byte in a closing brace line": edited(1662, b"}", b"} "),
            "a line inserted above": b"\n".join([*rows[:1300], b"", *rows[1300:]]),
            "CRLF line endings": reviewed.replace(b"\n", b"\r\n"),
            "truncated": b"\n".join(rows[:1500]),
        }
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, path)
            target.parent.mkdir(parents=True)
            target.write_bytes(reviewed)
            check_inactive(spec, root)
            self.assertEqual(len(matrix("public-egress", root)["shards"]["include"]), 12)
            for label, source in refused.items():
                target.write_bytes(source)
                with self.subTest(label):
                    with self.assertRaisesRegex(ValueError, "re-review exclusions"):
                        check_inactive(spec, root)
                    with self.assertRaisesRegex(ValueError, "re-review exclusions"):
                        matrix("public-egress", root)

    def test_re_pin_updates_the_item_digest_and_the_whole_file_digest(self):
        spec = SCOPES["public-egress"]
        (path,) = spec["files"]
        reviewed = (ROOT / path).read_bytes()
        rows = reviewed.split(b"\n")
        self.assertEqual(rows[1456], b"pub(super) mod custody {")
        outside = list(rows)
        outside[1456] = b"#[strip_cfg] pub(super) mod custody {"
        outside_bytes = b"\n".join(outside)
        self.assertEqual(outside_bytes.count(b"\n"), reviewed.count(b"\n"))
        for item in spec["inactive_items"]:
            self.assertEqual(item_digest(outside_bytes, item["lines"]), item["sha256"])
        changed = list(rows)
        self.assertIn(b"O_NONBLOCK", changed[1476])
        changed[1476] = changed[1476].replace(b"O_NONBLOCK", b"O_NONBLOCX", 1)
        edited = b"\n".join(changed)

        def with_pins(source, *, items=False, whole_file=False):
            updated = dict(spec)
            updated["inactive_items"] = [dict(item) for item in spec["inactive_items"]]
            if items:
                updated["inactive_items"] = [
                    {**item, "sha256": item_digest(source, item["lines"])}
                    for item in updated["inactive_items"]
                ]
            if whole_file:
                updated["file_sha256"] = file_digest(source)
            return updated

        with tempfile.TemporaryDirectory() as root:
            target = Path(root, path)
            target.parent.mkdir(parents=True)
            target.write_bytes(reviewed)
            check_inactive(spec, root)
            target.write_bytes(outside_bytes)
            with self.assertRaisesRegex(ValueError, "file digest differs from its reviewed bytes"):
                check_inactive(spec, root)
            file_only = with_pins(outside_bytes, whole_file=True)
            check_inactive(file_only, root)
            self.assertEqual(file_only["file_sha256"], file_digest(outside_bytes))
            self.assertNotEqual(file_only["file_sha256"], spec["file_sha256"])
            target.write_bytes(edited)
            with self.assertRaisesRegex(ValueError, "re-review exclusions"):
                check_inactive(with_pins(edited, items=True), root)
            with self.assertRaisesRegex(ValueError, "Lines 1474-1478 differ"):
                check_inactive(with_pins(edited, whole_file=True), root)
            both = with_pins(edited, items=True, whole_file=True)
            check_inactive(both, root)
            self.assertTrue(all(line.endswith(" pinned") for line in pin_report(both, root)))
            self.assertNotEqual(both["file_sha256"], spec["file_sha256"])
            self.assertNotEqual(both["inactive_items"][0]["sha256"], spec["inactive_items"][0]["sha256"])
            for old, new in zip(spec["inactive_items"][1:], both["inactive_items"][1:], strict=True):
                self.assertEqual(old["sha256"], new["sha256"])

    def test_pinned_item_shape_keeps_a_re_pin_honest(self):
        def item(lines, excludes, rows):
            source = "\n".join(rows).encode() + b"\n"
            return source, {"lines": lines, "excludes": excludes, "sha256": item_digest(source, lines)}

        valid = [
            "fn shared() {}",                                     # 1
            "#[cfg(unix)]",                                       # 2
            "fn unix() -> u32 {",                                 # 3
            "    let a = 1 | 2;",                                 # 4
            "    if a > 0 { a } else { 0 }",                      # 5
            "}",                                                  # 6
        ]
        source, good = item([2, 6], [4, 5], valid)
        check_item(source, good)
        bad_digest = dict(good, sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "differ from their reviewed bytes"):
            check_item(source, bad_digest)
        cases = {
            "not a reviewed inactive gate": (valid[:1] + ["#[cfg(windows)]"] + valid[2:], [2, 6], [4]),
            "does not open the gated item": (valid[:2] + ["fn unix() -> u32", "{", "    1", "}"], [2, 6], [4]),
            "closes before line": (valid[:3] + ["}", "fn active() {", "}"], [2, 6], [5]),
            "is not inside the gated item": (valid, [2, 6], [3]),
            "separates line 5 from its gate": (valid[:3] + ['    let s = "x";', "    s.len()", "}"], [2, 6], [5]),
            # A comment that could carry syntax or a brace still separates.
            "separates line 5 from its gate ": (valid[:3] + ["    // note {}", "    1", "}"], [2, 6], [5]),
            "separates line 5 from its gate  ": (valid[:3] + ["    // isn't", "    1", "}"], [2, 6], [5]),
            "separates line 5 from its gate   ": (valid[:3] + ["    /// doc", "    1", "}"], [2, 6], [5]),
            "separates line 5 from its gate    ": (valid[:3] + ["    //! inner", "    1", "}"], [2, 6], [5]),
            "separates line 5 from its gate     ": (valid[:3] + ["    // see /* x", "    1", "}"], [2, 6], [5]),
            "separates line 5 from its gate      ": (valid[:3] + ["    let a = 1; // note", "    a", "}"],
                                                     [2, 6], [5]),
            "separates line 5 from its gate       ": (valid[:3] + ["    // a // b", "    1", "}"], [2, 6], [5]),
        }
        for message, (rows, lines, excludes) in cases.items():
            source, pinned = item(lines, excludes, rows)
            with self.subTest(message), self.assertRaisesRegex(ValueError, message.strip()):
                check_item(source, pinned)
        # An inert whole-line comment (e.g. a `// SAFETY:` note) neither hides
        # syntax nor moves the brace count, so it may precede an excluded line.
        source, inert = item([2, 6], [5], valid[:3] + ["    // SAFETY: no preconditions.", "    1", "}"])
        check_item(source, inert)
        with self.assertRaisesRegex(ValueError, "outside the file"):
            item_digest(b"one\n", [1, 5])

    @patch("collect_mutants.check_inactive")
    def test_workflow_matrix_has_one_job_per_shard_of_each_selected_scope(self, checked):
        plan = matrix("all")
        self.assertEqual(checked.call_count, len(SCOPES))
        self.assertEqual([row["scope"] for row in plan["scopes"]["include"]], sorted(SCOPES))
        self.assertEqual(len(plan["shards"]["include"]), sum(spec["shards"] for spec in SCOPES.values()))
        single = matrix("public-egress")
        self.assertEqual(single["scopes"], {"include": [{"scope": "public-egress", "shards": 12,
                                                        "platform": PLATFORM}]})
        self.assertEqual([(row["shard"], row["shards"]) for row in single["shards"]["include"]],
                         [(index, 12) for index in range(12)])
        self.assertTrue(all(1 <= spec["shards"] <= 32 for spec in SCOPES.values()))
        with self.assertRaisesRegex(ValueError, "Unknown mutation scope"):
            matrix("whole-core")
        # The dispatch input offers exactly the defined scopes.
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/mutants.yml").read_text(encoding="utf-8")
        options = re.search(r"options:\n((?:\s+- \S+\n)+)", workflow)[1].split()
        self.assertEqual(sorted(option for option in options if option != "-"), sorted(["all", *SCOPES]))

    def test_shard_slices_match_cargo_mutants_listings(self):
        # Shard sizes `cargo mutants --list --shard K/N` printed for the 47 vm-policy mutants (27.1.0).
        names = [str(index) for index in range(47)]
        for count, sizes in ((6, [8, 8, 8, 8, 8, 7]), (5, [10, 10, 10, 10, 7]), (10, [5] * 9 + [2])):
            with self.subTest(count=count):
                slices = [shard_slice(names, index, count) for index in range(count)]
                self.assertEqual([len(part) for part in slices], sizes)
                self.assertEqual(sum(slices, []), names)

    def test_backup_custody_matrices_preserve_every_populated_december_21_slice(self):
        for scope, total, old_count in (("compose-backup-custody", 105, 13),
                                        ("compose-backup-custody-unix", 73, 12)):
            with self.subTest(scope=scope):
                names = list(range(total))
                old_slices = [shard_slice(names, k, old_count) for k in range(old_count)]
                jobs = matrix(scope)["shards"]["include"]
                scheduled = [shard_slice(names, job["shard"], job["shards"]) for job in jobs]
                self.assertEqual(scheduled, old_slices[:-1])
                self.assertTrue(all(scheduled))
                self.assertEqual(sum(scheduled, []), names)

    def test_slow_scope_matrices_cover_the_scheduled_inventories_without_empty_shards(self):
        # Inventories published by the December 14 and 21 Mutants runs.
        for scope, total in (("service-owner-profile-fence", 106),
                             ("service-owner-profile-fence", 104),
                             ("cluster-peer-wire", 125)):
            with self.subTest(scope=scope, total=total):
                names = list(range(total))
                jobs = matrix(scope)["shards"]["include"]
                scheduled = [shard_slice(names, job["shard"], job["shards"]) for job in jobs]
                self.assertTrue(all(scheduled))
                self.assertEqual(sum(scheduled, []), names)

    def test_complete_shard_set_merges_and_scores_caught_over_caught_plus_missed(self):
        summary = self.summary()
        self.assertEqual({key: summary[key] for key in ("total", "caught", "missed", "timeout", "unviable")},
                         {"total": 7, "caught": 3, "missed": 2, "timeout": 1, "unviable": 1})
        self.assertEqual(summary["score_percent"], 60.0)
        self.assertEqual(summary["missed_mutants"], sorted([mutant(LABELS[1]), mutant(LABELS[6])]))
        self.assertEqual((summary["files"], summary["tests"], summary["shards"]),
                         (SCOPES["vm-policy"]["files"], ["vm_policy"], 2))
        self.assertEqual(read_summary(summary), summary)
        self.assertEqual(self.summary(shards=self.shards[::-1]), summary)
        unsharded = outcomes(*[(label, "CaughtMutant") for label in LABELS])
        whole = self.summary(shards=[("0/1", unsharded)], lists=[self.listed])
        self.assertEqual((whole["shards"], whole["total"], whole["score_percent"]), (1, 7, 100.0))

    def test_missing_or_repeated_shards_are_refused(self):
        first, second = self.shards
        cases = {
            "Expected each of the 2 shards exactly once": [first],
            "Expected each of the 2 shards exactly once ": [first, first, second],
            "Expected each of the 2 shards exactly once  ": [first, ("0/2", second[1])],
            # One shard's outcomes offered as a complete unsharded sweep.
            "Shard 0/1 outcomes differ from its slice": [("0/1", first[1])],
            # Shard outcomes under the wrong label.
            "Shard 0/2 outcomes differ from its slice": [("0/2", second[1]), ("1/2", first[1])],
            "same shard count": [first, ("1/3", second[1])],
            "Shard must be K/N": [("2/2", second[1]), first],
        }
        for message, shards in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message.strip()):
                self.summary(shards=shards)
        with self.assertRaisesRegex(ValueError, "same shard count"):
            self.summary(shards=[])

    def test_outcomes_or_lists_from_another_target_are_refused(self):
        rows = [(label, "CaughtMutant") for label in LABELS]
        foreign = {
            "outside scope vm-policy": outcomes(*rows, file="crates/arxd/src/vm/other.rs"),
            "package and test targets": outcomes(*rows, target="other_target"),
        }
        for message, document in foreign.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                self.summary(shards=[("0/1", document)], lists=[self.listed])
        wrong_build = outcomes(*rows)
        for argv in (
            wrong_build["outcomes"][0]["phase_results"][0]["argv"],
            wrong_build["outcomes"][1]["phase_results"][1]["argv"],
        ):
            for change in ("--lib", "--workspace", "--package=other@0.1.0"):
                with self.subTest(change=change):
                    argv.append(change)
                    with self.assertRaisesRegex(ValueError, "package and test targets"):
                        self.summary(shards=[("0/1", wrong_build)], lists=[self.listed])
                    argv.pop()
        other = listing(*LABELS, file="crates/arxd/src/vm/other.rs")
        for message, lists in {
            "Mutant list has a mutant outside scope": [other],
            "different mutant lists": [self.listed, listing(*LABELS[:-1])],
            "repeats a mutant": [listing(*LABELS, LABELS[0])],
            "nonempty JSON array": [[]],
            "Expected the scope's mutant list": [],
        }.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                self.summary(lists=lists)
        # A full sweep of an outdated list does not match the scope's current mutants.
        with self.assertRaisesRegex(ValueError, "differ from its slice"):
            self.summary(lists=[listing(*LABELS, "99:1: replace + with -")] * 2)

    def test_score_rounds_to_hundredths_and_needs_a_judged_mutant(self):
        self.assertEqual(score_percent(2, 1), 66.67)
        self.assertEqual(score_percent(1, 0), 100.0)
        with self.assertRaisesRegex(ValueError, "undefined"):
            score_percent(0, 0)
        labels = ("1:1: x", "2:2: y")
        with self.assertRaisesRegex(ValueError, "undefined"):
            self.summary(shards=[("0/1", outcomes((labels[0], "Unviable"), (labels[1], "Timeout")))],
                         lists=[listing(*labels)])

    def test_incomplete_or_inconsistent_outcomes_are_refused(self):
        one = listing("1:1: a")
        cases = {
            "Baseline did not pass": outcomes(("1:1: a", "CaughtMutant"), baseline="Failure"),
            "did not finish": outcomes(("1:1: a", "CaughtMutant"), end_time=None),
            "Expected cargo-mutants": outcomes(("1:1: a", "CaughtMutant"), cargo_mutants_version="27.0.0"),
            "missed total disagrees": outcomes(("1:1: a", "MissedMutant"), missed=0),
            "mutant totals disagree": outcomes(("1:1: a", "CaughtMutant"), total_mutants=2),
            "Unclassified": outcomes(("1:1: a", "Failure")),
            "differ from its slice": outcomes(("1:1: a", "CaughtMutant"), ("1:1: a", "CaughtMutant")),
            "no recorded cargo phases": outcomes(("1:1: a", "CaughtMutant")),
        }
        del cases["no recorded cargo phases"]["outcomes"][1]["phase_results"]
        cases["object with an outcomes list"] = outcomes(("1:1: a", "CaughtMutant"), outcomes={})
        for message, document in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                self.summary(shards=[("0/1", document)], lists=[one])
        with self.assertRaisesRegex(ValueError, "Commit"):
            summarize("vm-policy", self.shards, [self.listed], commit="72cf3efa", platform=PLATFORM)
        with self.assertRaisesRegex(ValueError, "object with an outcomes list"):
            self.summary(shards=[("0/1", [])], lists=[one])

    def test_verdicts_need_the_build_and_test_phases_that_produce_them(self):
        one = listing("1:1: a")

        def verdict(summary, edit):
            document = outcomes(("1:1: a", summary))
            edit(document["outcomes"][1]["phase_results"])
            return document

        build_ok = {"process_status": "Success"}
        test_failed = {"process_status": {"Failure": 101}}

        def stripped(results):
            results.pop()  # the Test phase

        cases = {
            "CaughtMutant without its Test": verdict("CaughtMutant", stripped),
            "MissedMutant without its Test": verdict("MissedMutant", stripped),
            "CaughtMutant without its Build": verdict("CaughtMutant", lambda r: r.pop(0)),
            "CaughtMutant whose tests passed": verdict("CaughtMutant", lambda r: r[1].update(build_ok)),
            "MissedMutant whose tests failed": verdict("MissedMutant", lambda r: r[1].update(test_failed)),
            "timeout recorded as caught": verdict("CaughtMutant", lambda r: r[1].update(process_status="Timeout")),
            "unviable build recorded as caught": verdict(
                "CaughtMutant", lambda r: (r.pop(), r[0].update(test_failed))),
            "unviable build that also ran tests": verdict("Unviable", lambda r: r.append(
                outcomes(("1:1: a", "CaughtMutant"))["outcomes"][1]["phase_results"][1])),
            "Test phase repeated": verdict("CaughtMutant", lambda r: r.append(r[1])),
            "Test phase that did not run": verdict("CaughtMutant", lambda r: r[1].pop("process_status")),
            "Test phase with an unknown exit": verdict("CaughtMutant", lambda r: r[1].update(process_status="Other")),
            "Test phase killed by a signal": verdict(
                "CaughtMutant", lambda r: r[1].update(process_status={"Signalled": 9})),
            "Test failure with exit 0": verdict("CaughtMutant", lambda r: r[1].update(process_status={"Failure": 0})),
            "Test failure with a boolean exit": verdict(
                "CaughtMutant", lambda r: r[1].update(process_status={"Failure": True})),
            "Test relabelled as a second Build": verdict(
                "CaughtMutant", lambda r: r[1].update(phase="Build", argv=r[0]["argv"])),
        }
        for case, document in cases.items():
            with self.subTest(case), self.assertRaisesRegex(
                    ValueError, r"(CaughtMutant|MissedMutant|Unviable) outcome is not backed by its recorded Build "
                                r"and Test phases"):
                self.summary(shards=[("0/1", document)], lists=[one])
        # A Test phase that ran a different command is refused even when its result fits the verdict.
        for change in (["test", "--no-run"], ["test", "--doc"], ["run"]):
            document = verdict("CaughtMutant", lambda r: r[1]["argv"][1:2].clear())
            document["outcomes"][1]["phase_results"][1]["argv"][1:1] = change
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "package and test targets"):
                self.summary(shards=[("0/1", document)], lists=[one])
        # The baseline must have built and passed the scope's tests; its label alone is not enough.
        for case, edit in {
            "no Test": lambda r: r.pop(),
            "failed Test": lambda r: r[1].update(test_failed),
            "timed-out Test": lambda r: r[1].update(process_status="Timeout"),
            "no Build": lambda r: r.pop(0),
        }.items():
            document = outcomes(("1:1: a", "CaughtMutant"))
            edit(document["outcomes"][0]["phase_results"])
            with self.subTest(baseline=case), self.assertRaisesRegex(
                    ValueError, "Baseline outcome is not backed by its recorded Build and Test phases"):
                self.summary(shards=[("0/1", document)], lists=[one])
        # Build-only outcomes that cargo-mutants records are still accepted.
        build_timeout = verdict("Timeout", lambda r: (r.pop(), r[0].update(process_status="Timeout")))
        labels = ("1:1: a", "2:2: b", "3:3: c")
        accepted = outcomes(("1:1: a", "Timeout"), ("2:2: b", "Unviable"), ("3:3: c", "CaughtMutant"))
        accepted["outcomes"][1] = build_timeout["outcomes"][1]
        self.assertEqual(accepted["outcomes"][1]["phase_results"][0]["process_status"], "Timeout")
        self.assertEqual(len(accepted["outcomes"][1]["phase_results"]), 1)
        summary = self.summary(shards=[("0/1", accepted)], lists=[listing(*labels)])
        self.assertEqual({key: summary[key] for key in ("caught", "missed", "timeout", "unviable")},
                         {"caught": 1, "missed": 0, "timeout": 1, "unviable": 1})

    def test_failure_exit_codes_must_fit_cargo_mutants_signed_32_bit_exit(self):
        one = listing("1:1: a")

        def caught_with_exit(code):
            document = outcomes(("1:1: a", "CaughtMutant"))
            document["outcomes"][1]["phase_results"][1]["process_status"] = {"Failure": code}
            return document

        for code in (-2**31, 2**31 - 1):
            with self.subTest(accepted=code):
                summary = self.summary(shards=[("0/1", caught_with_exit(code))], lists=[one])
                self.assertEqual((summary["caught"], summary["missed"]), (1, 0))
        for code in (2**31, -2**31 - 1):
            with self.subTest(refused=code), self.assertRaisesRegex(
                    ValueError, "^Outcome phase exit code is outside cargo-mutants' signed 32-bit range$"):
                self.summary(shards=[("0/1", caught_with_exit(code))], lists=[one])

    def test_reader_rejects_summaries_that_no_longer_match_their_scope(self):
        summary = self.summary()
        for key, value in {
            "files": ["crates/arxd/src/vm/policy.rs", "crates/arxd/src/vm/model.rs"],
            "tests": [],
            "command": "cargo mutants --in-place",
            "score_percent": 99.0,
            "missed_mutants": [],
            "total": 8,
            "cargo_mutants_version": "26.0.0",
            "scope": "whole-core",
            "shards": 0,
        }.items():
            with self.subTest(key), self.assertRaises(ValueError):
                read_summary({**summary, key: value})

    def test_existing_scope_commands_stay_byte_identical(self):
        # Existing integration-test scopes use these exact commands. Changing
        # a scope's command, including a deliberate re-pin, resets its baseline.
        commands = {
            "vm-policy": "cargo mutants --no-shuffle --test-package arxd --file crates/arxd/src/vm/policy.rs "
                         "-o OUT --cargo-arg=--locked --cargo-arg=--test --cargo-arg=vm_policy",
            "public-egress": "cargo mutants --no-shuffle --test-package arxd --file "
                             "crates/arxd/src/vm/public_egress.rs --exclude-re "
                             "^crates/arxd/src/vm/public_egress\\.rs:(1477|1500|1532|1535|1620|1625|1652): -o OUT "
                             "--cargo-arg=--locked --cargo-arg=--test --cargo-arg=vm_public_egress "
                             "--cargo-arg=--test --cargo-arg=vm_public_egress_policy",
            "vm-paths": "cargo mutants --no-shuffle --test-package arxd --file crates/arxd/src/vm/paths.rs "
                        "-o OUT --cargo-arg=--locked --cargo-arg=--test --cargo-arg=vm_paths "
                        "--cargo-arg=--test --cargo-arg=vm_runtime",
        }
        for scope, command in commands.items():
            with self.subTest(scope):
                self.assertEqual(canonical_command(scope), command)
                self.assertNotIn("lib_tests", SCOPES[scope])
        self.assertEqual(phase_argv(SCOPES["vm-paths"], "Build"),
                         ["test", "--no-run", "--verbose", "--locked", "--test", "vm_paths", "--test", "vm_runtime"])
        self.assertEqual(phase_argv(SCOPES["vm-paths"], "Test"),
                         ["test", "--verbose", "--locked", "--test", "vm_paths", "--test", "vm_runtime"])
        # A summary of a test-target scope carries no library judge, and a smuggled one is refused.
        summary = self.summary()
        self.assertNotIn("lib_tests", summary)
        self.assertNotIn("lib_tests", mutation_metric(summary)["details"])
        with self.assertRaisesRegex(ValueError, "lib_tests differs"):
            read_summary({**summary, "lib_tests": "policy::tests::"})

    def test_each_scope_is_judged_by_test_targets_or_one_library_filter(self):
        for name, spec in SCOPES.items():
            with self.subTest(name):
                tests, lib_tests = judge(spec)
                self.assertTrue(bool(tests) != (lib_tests is not None))
        self.assertEqual(judge({"tests": [], "lib_tests": "security::tests::"}), ([], "security::tests::"))
        self.assertEqual(judge({"tests": [], "lib_tests": "vm::windows::tests::"}), ([], "vm::windows::tests::"))
        for spec, message in (
            ({"tests": []}, "needs test targets or a library test filter"),
            ({"tests": ["vm_policy"], "lib_tests": "policy::tests::"}, "not both"),
        ):
            with self.subTest(spec=spec), self.assertRaisesRegex(ValueError, message):
                judge(spec)
        # Only one module path: no libtest flag, no second filter, no unanchored tail.
        for lib_tests in ("security::tests", "--exact", "--include-ignored", "security::tests:: --exact",
                          "security::tests::x", "Security::tests::", "::", "", "security:::tests::", 5,
                          ["security::tests::"]):
            spec = {"tests": [], "lib_tests": lib_tests}
            with self.subTest(lib_tests=lib_tests), self.assertRaisesRegex(ValueError, "module path ending in ::"):
                judge(spec)
            with self.subTest(argv=lib_tests), patch.dict(SCOPES, {"lib-scope": {**LIB_SCOPE, **spec}}), \
                    self.assertRaisesRegex(ValueError, "module path ending in ::"):
                mutants_argv("lib-scope", "out")

    @patch.dict(SCOPES, {"lib-scope": LIB_SCOPE})
    def test_library_judge_builds_only_the_lib_tests_and_filters_the_test_phase(self):
        argv = mutants_argv("lib-scope", "D:/out", jobs=2, shard="0/3")
        self.assertEqual(argv[-5:], ["-o", "D:/out", "--cargo-arg=--locked", "--cargo-arg=--lib",
                                     "--cargo-test-arg=security::tests::"])
        self.assertNotIn("--", argv)
        self.assertNotIn("--cargo-arg=--test", argv)
        self.assertEqual(canonical_command("lib-scope"),
                         "cargo mutants --no-shuffle --test-package arxd --file crates/arxd/src/security.rs "
                         "-o OUT --cargo-arg=--locked --cargo-arg=--lib --cargo-test-arg=security::tests::")
        # Listing runs no tests, so it is the same as for a test-target scope.
        self.assertEqual(list_argv("lib-scope"), [
            "cargo", "mutants", "--list", "--json", "--no-shuffle", "--test-package", "arxd",
            "--file", "crates/arxd/src/security.rs",
        ])
        # cargo-mutants appends --cargo-arg to both phases and --cargo-test-arg to Test only.
        self.assertEqual(phase_argv(LIB_SCOPE, "Build"), ["test", "--no-run", "--verbose", "--locked", "--lib"])
        self.assertEqual(phase_argv(LIB_SCOPE, "Test"),
                         ["test", "--verbose", "--locked", "--lib", "security::tests::"])
        labels = ("114:5: replace private -> Result<()> with Ok(())", "135:19: replace != with == in private",
                  "192:5: replace user_scope_dpapi -> bool with true")
        listed = listing(*labels, file=SECURITY)

        def sweep():
            return lib_outcomes((labels[0], "CaughtMutant"), (labels[1], "MissedMutant"), (labels[2], "Unviable"))

        summary = summarize("lib-scope", [("0/1", sweep())], [listed], commit=COMMIT, platform=PLATFORM,
                            baseline_logs=[lib_log(*SECURITY_TESTS)])
        self.assertEqual((summary["tests"], summary["lib_tests"]), ([], "security::tests::"))
        self.assertEqual(list(summary)[list(summary).index("tests") + 1:][:2], ["lib_tests", "lib_tests_passed"])
        self.assertEqual(summary["lib_tests_passed"], 2)
        self.assertEqual((summary["caught"], summary["missed"], summary["unviable"], summary["score_percent"]),
                         (1, 1, 1, 50.0))
        self.assertEqual(read_summary(summary), summary)
        row = mutation_metric(summary)
        self.assertEqual((row["details"]["lib_tests"], row["details"]["lib_tests_passed"], row["details"]["command"]),
                         ("security::tests::", 2, canonical_command("lib-scope")))
        for key, value in {"lib_tests": "security::", "tests": ["security"]}.items():
            with self.subTest(changed=key), self.assertRaisesRegex(ValueError, f"{key} differs"):
                read_summary({**summary, key: value})
        dropped = dict(summary)
        del dropped["lib_tests"]
        with self.assertRaisesRegex(ValueError, "lib_tests differs"):
            read_summary(dropped)
        # Each phase must be exactly the library judge: an unfiltered or refiltered
        # Test, a filtered Build, a missing --lib or an integration target is refused.
        for case, (index, edit) in {
            "Test without its filter": (1, lambda argv: argv.pop()),
            "Test with another filter": (1, lambda argv: argv.__setitem__(-1, "security::")),
            "Test with a second filter": (1, lambda argv: argv.append("vm::")),
            "Test without --lib": (1, lambda argv: argv.remove("--lib")),
            "Build with the filter": (0, lambda argv: argv.append("security::tests::")),
            "Build without --lib": (0, lambda argv: argv.remove("--lib")),
            "Build of an integration target": (0, lambda argv: argv.extend(["--test", "vm_policy"])),
        }.items():
            for outcome in (0, 1):
                changed = sweep()
                edit(changed["outcomes"][outcome]["phase_results"][index]["argv"])
                with self.subTest(case, outcome=outcome), self.assertRaisesRegex(ValueError, "package and test"):
                    summarize("lib-scope", [("0/1", changed)], [listed], commit=COMMIT, platform=PLATFORM,
                              baseline_logs=[lib_log(*SECURITY_TESTS)])
        # A test-target sweep never stands in for the library judge, nor the reverse.
        with self.assertRaisesRegex(ValueError, "package and test targets"):
            summarize("lib-scope", [("0/1", outcomes((labels[0], "CaughtMutant"), file=SECURITY))], [listed],
                      commit=COMMIT, platform=PLATFORM, baseline_logs=[lib_log(*SECURITY_TESTS)])
        with self.assertRaisesRegex(ValueError, "package and test targets"):
            self.summary(shards=[("0/1", lib_outcomes((LABELS[0], "CaughtMutant"), file=POLICY))],
                         lists=[listing(LABELS[0])])

    @patch.dict(SCOPES, {"lib-scope": LIB_SCOPE})
    def test_library_baseline_must_run_tests_of_its_module_only(self):
        self.assertEqual(baseline_tests(LIB_SCOPE, lib_log(*SECURITY_TESTS)), sorted(SECURITY_TESTS))
        self.assertEqual(baseline_tests(LIB_SCOPE, lib_log(*SECURITY_TESTS).replace(b"\n", b"\r\n")),
                         sorted(SECURITY_TESTS))
        # cargo-mutants names cargo by its full path when Cargo set $CARGO, doubling backslashes.
        full_path = lib_log(*SECURITY_TESTS).replace(
            b"*** cargo test", rb"*** C:\\Users\\x\\.rustup\\toolchains\\1.95.0\\bin\\cargo.exe test")
        self.assertEqual(baseline_tests(LIB_SCOPE, full_path), sorted(SECURITY_TESTS))
        with self.assertRaisesRegex(ValueError, "one Test command"):
            baseline_tests(LIB_SCOPE, full_path.replace(b"cargo.exe test --verbose", b"rustc.exe test --verbose"))
        ignored = lib_log(*SECURITY_TESTS, ignored=["security::tests::slow"])
        self.assertEqual(baseline_tests(LIB_SCOPE, ignored), sorted(SECURITY_TESTS))
        cases = {
            # Review of #515: a valid filter that matches nothing passes its baseline.
            "ran no test under security::tests::": lib_log(),
            "ran no test under security::tests:: ": lib_log(ignored=["security::tests::slow"]),
            # libtest matches substrings: a look-alike module is refused, not counted.
            "outside security::tests::: sibling::my_security::tests::x":
                lib_log(*SECURITY_TESTS, "sibling::my_security::tests::x"),
            "outside security::tests::: other::security::tests::y": lib_log("other::security::tests::y"),
            "disagree with its libtest totals": lib_log(*SECURITY_TESTS, running=3),
            "disagree with its libtest totals ": lib_log(*SECURITY_TESTS, reported=1),
            "disagree with its libtest totals  ": lib_log(SECURITY_TESTS[0], SECURITY_TESTS[0]),
            "exactly one passing library test run ": lib_log(*SECURITY_TESTS).replace(b"0 failed", b"1 failed"),
            "exactly one passing library test run  ": lib_log(*SECURITY_TESTS).replace(b"test result: ok.", b""),
            "the scope's one Test command": lib_log(*SECURITY_TESTS, test_filter="security::"),
            "the scope's one Test command ": lib_log(*SECURITY_TESTS).replace(b" --lib security", b" security"),
            "the scope's one Test command  ": lib_log(*SECURITY_TESTS).replace(b"*** cargo test --verbose", b"***"),
            "not UTF-8": lib_log(*SECURITY_TESTS) + b"\xff",
        }
        for message, log in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, re.escape(message.strip())):
                baseline_tests(LIB_SCOPE, log)
        with self.assertRaisesRegex(ValueError, "Only a library-judged scope"):
            baseline_tests(SCOPES["vm-policy"], lib_log(*SECURITY_TESTS))

    def test_library_baseline_requires_one_matching_test_package(self):
        log = lib_log(*SECURITY_TESTS)
        package = b"--package=arxd@0.1.0"
        header = b"*** cargo test --verbose " + package
        for valid in (b"arxd", b"arxd@0.1.0", b"arxd@1.2.3-rc.1+build", b"arxd@1.2.3+001"):
            with self.subTest(package=valid):
                self.assertEqual(baseline_tests(LIB_SCOPE, log.replace(header, b"*** cargo test --verbose --package=" + valid)),
                                 sorted(SECURITY_TESTS))
        for args in (b"--package=other@0.1.0 ", b"", package + b" --package=arxd ", b"--package=arxd@ ",
                     b"--package=arxd@garbage ", b"--package=arxd@1.2 ", b"--package=arxd@01.2.3 ",
                     b"--package=arxd@1.2.3-rc.01 ", b"--package=arxd@1.2.3-rc..1 ", b"--package=arxd@1.2.3+ "):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "one Test command"):
                baseline_tests(LIB_SCOPE, log.replace(header + b" ", b"*** cargo test --verbose " + args))

    def test_library_baseline_decodes_escaped_cargo_path(self):
        log = lib_log(*SECURITY_TESTS).replace(
            b"*** cargo test", rb"*** C:\\Program\ Files\\Bob\'s\ Tools\\bin\\cargo.exe test")
        self.assertEqual(baseline_tests(LIB_SCOPE, log), sorted(SECURITY_TESTS))

    def test_library_baseline_counts_only_an_ordered_successful_test_phase(self):
        log = lib_log(*SECURITY_TESTS)
        exit_marker = b"*** result: Success\n"
        test_header = b"*** cargo test --verbose"
        build, _, test = log.partition(test_header)
        setup, _, run_and_exit = test.partition(b"\nrunning ")
        run, _, _ = (b"\nrunning " + run_and_exit).partition(exit_marker)
        cases_only, _, totals = run.partition(b"test result:")
        result = b"test result:" + totals
        failed = b"test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n"
        prefix = build + test_header + setup
        cases = {
            "run in Build": build.replace(exit_marker, run + exit_marker) + test_header + setup + exit_marker,
            "run after exit": prefix + b"\n" + exit_marker + run,
            "result before cases": prefix + b"\n" + result + cases_only + exit_marker,
            "extra failure before run": prefix + b"\n" + failed + run + exit_marker,
            "extra failure after pass": prefix + run + failed + exit_marker,
            "two runs": prefix + run + run + exit_marker,
            "extra passing result": prefix + run + result + exit_marker,
            "unexpected setup output": prefix + b"\nerror: Test did not run\n" + run + exit_marker,
            "unexpected output after totals": prefix + run + b"failures:\n" + exit_marker,
            "wrong executable filter": log.replace(b"security::tests::`", b"sibling::tests::`"),
            "missing exit": prefix + run,
            "failed exit": prefix + run + b"*** result: Failure(101)\n",
        }
        for case, bad_log in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                baseline_tests(LIB_SCOPE, bad_log)
        # Earlier output is outside the Test phase and does not affect its counts.
        self.assertEqual(baseline_tests(LIB_SCOPE, run + log), sorted(SECURITY_TESTS))

    def test_library_baseline_requires_exactly_one_newline_terminated_final_exit(self):
        log = lib_log(*SECURITY_TESTS)
        cases = {
            "missing final newline": log[:-1],
            "appended failure": log + b"\n*** result: Failure(101)\n",
            "appended success": log + b"\n*** result: Success\n",
            "trailing blank line": log + b"\n",
            "trailing stray carriage return": log + b"\r",
            "trailing text": log + b"error: stopped after reported success\n",
            "trailing phase": log + log.split(b"*** baseline\n", 1)[1],
        }
        for case, bad_log in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                baseline_tests(LIB_SCOPE, bad_log)

    @patch.dict(SCOPES, {"lib-scope": LIB_SCOPE})
    def test_summary_refuses_a_library_sweep_whose_baseline_ran_nothing(self):
        labels = ("114:5: replace private -> Result<()> with Ok(())", "135:19: replace != with == in private")
        listed = listing(*labels, file=SECURITY)
        # The reviewer's sweep: the baseline passed, and every mutant was "missed".
        vacuous = lib_outcomes((labels[0], "MissedMutant"), (labels[1], "MissedMutant"))

        def merge(logs, shards=None):
            return summarize("lib-scope", shards or [("0/1", vacuous)], [listed] * len(shards or [0]),
                             commit=COMMIT, platform=PLATFORM, baseline_logs=logs)

        self.assertEqual(merge([lib_log(*SECURITY_TESTS)])["missed"], 2)
        with self.assertRaisesRegex(ValueError, "ran no test under security::tests::"):
            merge([lib_log()])
        for logs in (None, [], [lib_log(*SECURITY_TESTS)] * 2):
            with self.subTest(logs=logs), self.assertRaisesRegex(ValueError, "needs each shard's baseline log"):
                merge(logs)
        halves = [("0/2", lib_outcomes((labels[0], "CaughtMutant"))),
                  ("1/2", lib_outcomes((labels[1], "CaughtMutant")))]
        self.assertEqual(merge([lib_log(*SECURITY_TESTS)] * 2, halves)["caught"], 2)
        with self.assertRaisesRegex(ValueError, "ran different library tests"):
            merge([lib_log(*SECURITY_TESTS), lib_log(SECURITY_TESTS[0])], halves)
        with self.assertRaisesRegex(ValueError, "ran no test"):
            merge([lib_log(*SECURITY_TESTS), lib_log()], halves)
        # A test-target scope takes no baseline logs, so its inputs stay as before.
        with self.assertRaisesRegex(ValueError, "Only a library-judged scope takes baseline logs"):
            summarize("vm-policy", self.shards, [self.listed] * 2, commit=COMMIT, platform=PLATFORM,
                      baseline_logs=[lib_log(*SECURITY_TESTS)] * 2)
        summary = merge([lib_log(*SECURITY_TESTS)])
        for value in (0, None, -1, True, "2"):
            changed = {**summary, "lib_tests_passed": value}
            if value is None:
                del changed["lib_tests_passed"]
            with self.subTest(lib_tests_passed=value), self.assertRaisesRegex(ValueError, "lib_tests_passed"):
                read_summary(changed)
        # Review minor of #515: a test-target summary may not carry library fields, even as null.
        plain = self.summary()
        for extra in ({"lib_tests": None}, {"lib_tests_passed": 3}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "lib_tests"):
                read_summary({**plain, **extra})

    @patch.dict(SCOPES, {"lib-scope": LIB_SCOPE})
    def test_empty_shard_requires_a_receipt_and_never_covers_dropped_mutants(self):
        labels = ("1:1: x", "2:2: y")
        listed = listing(*labels, file=SECURITY)

        def cargo(full_list, shard_list):
            def fake(argv, **_):
                if "--version" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=b"cargo-mutants 27.1.0\n")
                if "--list" in argv:
                    rows = shard_list if "--shard" in argv else full_list
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows).encode())
                # The real tool exits cleanly with no outcome or baseline for an empty slice.
                return subprocess.CompletedProcess(argv, 0)
            return fake

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            empty = root / "empty"
            with patch("collect_mutants.subprocess.run", side_effect=cargo(listed, [])) as invoked:
                self.assertEqual(collect_mutants.run("lib-scope", empty, 1, "2/3"), 0)
                self.assertTrue(all("--list" in call.args[0] or "--version" in call.args[0]
                                    for call in invoked.call_args_list))

            empty_outcomes = empty / "mutants.out/outcomes.json"
            receipt = empty_outcomes.read_bytes()
            self.assertFalse((empty / collect_mutants.BASELINE_LOG).exists())
            for full_list, shard_list, message in (
                ([], [], "nonempty JSON array"),
                (listed, listed[1:], "selected mutants for expected empty shard"),
            ):
                rejected = root / "rejected"
                with self.subTest(message), patch("collect_mutants.subprocess.run",
                                                 side_effect=cargo(full_list, shard_list)):
                    with self.assertRaisesRegex(ValueError, message):
                        collect_mutants.run("lib-scope", rejected, 1, "2/3")
                    self.assertFalse((rejected / "mutants.out/outcomes.json").exists())
            empty_list = empty / MUTANT_LIST
            doc = root / "outcomes.json"
            log = root / "baseline.log"
            log.write_bytes(lib_log(*SECURITY_TESTS))
            args = ["collect_mutants.py", "summarize", "--scope", "lib-scope", "--commit", COMMIT,
                    "--platform", PLATFORM]
            first = root / "first.json"
            first.write_text(json.dumps(lib_outcomes((labels[0], "CaughtMutant"))), encoding="utf-8")
            for index, path, baseline in ((0, first, log), (1, doc, log), (2, empty_outcomes, empty / "absent.log")):
                args.extend(["--shard", f"{index}/3", str(path), "--mutants", str(empty_list),
                             "--baseline-log", str(baseline)])

            def cli():
                output = io.StringIO()
                with patch("sys.argv", args), redirect_stdout(output):
                    self.assertEqual(collect_mutants.main(), 0)
                return json.loads(output.getvalue())

            good = lib_outcomes((labels[1], "MissedMutant"))
            doc.write_text(json.dumps(good), encoding="utf-8")
            summary = cli()
            self.assertEqual((summary["total"], summary["score_percent"], summary["lib_tests_passed"]), (2, 50, 2))
            empty_outcomes.unlink()
            with self.assertRaises(FileNotFoundError):
                cli()
            empty_outcomes.write_bytes(receipt[:-1])
            with self.assertRaises(json.JSONDecodeError):
                cli()
            empty_outcomes.write_bytes(receipt)
            forged = json.dumps({**json.loads(receipt), "shard": "1/3"}).encode()
            doc.write_bytes(forged)
            with self.assertRaisesRegex(ValueError, "cannot report an empty slice"):
                cli()
            for bad, message in ((dict(good, end_time=None), "did not finish"),
                                 (lib_outcomes(), "outcomes differ from its slice")):
                doc.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    cli()
            doc.write_text(json.dumps(good), encoding="utf-8")
            empty_list.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "nonempty JSON array"):
                cli()

    @patch.dict(SCOPES, {"lib-scope": LIB_SCOPE})
    def test_run_fails_the_shard_when_the_library_baseline_ran_nothing(self):
        listed = listing("114:5: replace private -> Result<()> with Ok(())", file=SECURITY)

        def cargo(log, status=2):
            def fake(argv, **_):
                if argv[:3] == ["cargo", "mutants", "--version"]:
                    return subprocess.CompletedProcess(argv, 0, stdout=b"cargo-mutants 27.1.0\n")
                if "--list" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(listed).encode())
                out = Path(argv[argv.index("-o") + 1])
                (out / "mutants.out/log").mkdir(parents=True, exist_ok=True)
                if log is not None:
                    (out / "mutants.out/log/baseline.log").write_bytes(log)
                return subprocess.CompletedProcess(argv, status)
            return fake

        with tempfile.TemporaryDirectory() as scratch:
            for name, (log, message) in {
                "tests ran": (lib_log(*SECURITY_TESTS), None),
                "zero tests": (lib_log(), "ran no test under security::tests::"),
                "look-alike": (lib_log("other::security::tests::y"), "outside security::tests::"),
                "no log": (None, "baseline.log"),
            }.items():
                output = Path(scratch, name)
                with self.subTest(name), patch("collect_mutants.subprocess.run", side_effect=cargo(log)):
                    if message is None:
                        self.assertEqual(collect_mutants.run("lib-scope", output, 1, "0/1"), 0)
                        self.assertTrue((output / MUTANT_LIST).is_file())
                    else:
                        with self.assertRaisesRegex((ValueError, OSError), message):
                            collect_mutants.run("lib-scope", output, 1, "0/1")
            # A test-target scope's run reads no baseline log.
            with patch("collect_mutants.subprocess.run", side_effect=cargo(None)), \
                    patch.dict(SCOPES, {"plain": {**SCOPES["vm-policy"], "files": [SECURITY]}}):
                self.assertEqual(collect_mutants.run("plain", Path(scratch, "plain"), 1, "0/1"), 0)

    def test_workflow_hands_library_scopes_their_baseline_logs(self):
        workflow = (ROOT / ".github/workflows/mutants.yml").read_text(encoding="utf-8")
        upload = workflow.partition("      - name: Upload library baseline log\n")[2].partition("\n\n")[0]
        self.assertIn("if: ${{ always() && steps.judge.outputs.kind == 'lib' }}", upload)
        self.assertIn("path: ${{ runner.temp }}/mutants/mutants.out/log/baseline.log", upload)
        self.assertEqual(workflow.count("${{ runner.temp }}/mutants/mutants.out/log/baseline.log"), 1)
        download = workflow.partition("      - name: Download library baseline logs\n")[2].partition("      - name:")[0]
        self.assertIn("if: ${{ steps.judge.outputs.kind == 'lib' }}", download)
        self.assertIn("pattern: mutants-baseline-${{ matrix.scope }}-shard-*", download)
        self.assertIn('collect_mutants.py judge --scope "$SCOPE"', workflow)
        self.assertIn('args+=(--baseline-log "$SHARDS/baselines/mutants-baseline-$SCOPE-shard-$k/baseline.log")',
                      workflow)
        with patch.dict(SCOPES, {"lib-scope": LIB_SCOPE}):
            for scope, kind in (("vm-policy", "tests"), ("public-egress", "tests"), ("lib-scope", "lib")):
                output = io.StringIO()
                with self.subTest(scope), patch("sys.argv", ["collect_mutants.py", "judge", "--scope", scope]), \
                        redirect_stdout(output):
                    self.assertEqual(collect_mutants.main(), 0)
                self.assertEqual(output.getvalue(), f"{kind}\n")

    def test_metric_row_is_measured_with_explicit_scope_details(self):
        row = mutation_metric(self.summary())
        self.assertEqual((row["status"], row["value"], row["unit"], row["direction"], row["measured_at_commit"]),
                         ("measured", 60.0, "percent", "higher", COMMIT))
        self.assertEqual(row["details"]["scope"], "vm-policy")
        self.assertEqual(row["details"]["files"], ["crates/arxd/src/vm/policy.rs"])
        self.assertEqual(row["details"]["command"], canonical_command("vm-policy"))
        self.assertEqual((row["details"]["caught"], row["details"]["missed"]), (3, 2))
        self.assertTrue(set(ratchet.DEFINITIONS["mutation_score"]) <= set(row["details"]))
        pending = mutation_metric()
        self.assertEqual((pending["status"], pending["value"]), ("unmeasured", None))


if __name__ == "__main__":
    unittest.main()
