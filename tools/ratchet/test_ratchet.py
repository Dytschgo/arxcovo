from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from collect_ci import attempts, ci_metrics, collect_ci, nearest_rank, runner_interruption
from collect_static import count_pedantic, issue_entries, known_issues, pedantic_lints, unsafe_blocks, workspace_code
from ratchet import GUARDED, compare, fitness, load_snapshot, main, metric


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
            if endpoint.endswith("page=1"):
                return [self.run_row(n, self.cutoff) for n in range(130, 30, -1)]
            if endpoint.endswith("page=2"):
                return [self.run_row(n, self.cutoff) for n in range(30, 10, -1)] + [
                    self.run_row(10, self.cutoff - timedelta(days=8)),
                ]
            self.fail(f"Unexpected endpoint {endpoint}")

        with patch("collect_ci.gh_json", side_effect=page) as api:
            values, details = collect_ci("sha-30", self.cutoff)
        self.assertEqual(api.call_count, 2)
        self.assertEqual(values, {
            "ci_wall_p50_s": 120, "ci_wall_p90_s": 120, "main_red_minutes_per_week": 0,
        })
        self.assertEqual(details["ci_wall_p50_s"]["sample_run_ids"], list(range(30, 10, -1)))
        self.assertEqual(details["ci_wall_p90_s"]["sample_run_ids_from"], "ci_wall_p50_s")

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


if __name__ == "__main__":
    unittest.main()
