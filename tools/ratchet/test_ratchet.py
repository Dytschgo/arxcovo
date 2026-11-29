from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from collect_ci import attempts, ci_metrics, collect_ci, nearest_rank, runner_interruption
from collect_static import count_pedantic, known_issues, pedantic_lints, unsafe_blocks, workspace_code
from collect_mutants import (
    CARGO_MUTANTS_VERSION, SCOPES, canonical_command, mutants_argv, read_summary, score_percent, summarize,
)
from ratchet import GUARDED, compare, fitness, load_snapshot, main, metric, mutation_metric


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
            path = root / "snapshot.json"
            path.write_text(json.dumps({"schema_version": 1, "metrics": self.reference}), encoding="utf-8")
            args = ["ratchet.py", "check", "--root", str(root), "--baseline", str(path), "--base-sha", base]
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch("sys.argv", args),
                patch("ratchet.command", side_effect=[head.encode(), b""] * 3),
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
                self.assertEqual(measure.call_count, 2)
            self.assertIn("unsafe_blocks: 10.1 -> 11", output.getvalue())
            self.assertIn("Ratchet regressions: unsafe_blocks", errors.getvalue())

    def test_regression_beyond_band_fails(self):
        self.observed["unsafe_blocks"]["value"] = 10.41
        self.assertEqual(compare(self.reference, self.observed), ["unsafe_blocks"])

    def test_within_band_and_exact_boundary_pass(self):
        self.observed["unsafe_blocks"]["value"] = 10.4
        self.observed["known_issue_weight"]["value"] = 10.2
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


COMMIT = "72cf3efa60af8295a551e0270dc9a04cd39ddfa1"
PLATFORM = "x86_64-pc-windows-msvc"


def outcomes(*rows, baseline="Success", **overrides):
    """A cargo-mutants outcomes.json document with consistent totals."""
    keys = {"CaughtMutant": "caught", "MissedMutant": "missed", "Timeout": "timeout", "Unviable": "unviable"}
    document = {
        "outcomes": [{"scenario": "Baseline", "summary": baseline}] + [
            {"scenario": {"Mutant": {"name": name}}, "summary": summary} for name, summary in rows
        ],
        "total_mutants": len(rows), "success": 0,
        "end_time": "2026-11-29T12:00:00Z", "cargo_mutants_version": CARGO_MUTANTS_VERSION,
        **{key: sum(summary == outcome for _, summary in rows) for outcome, key in keys.items()},
    }
    document.update(overrides)
    return document


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.shards = [
            outcomes(("a: replace > with >=", "CaughtMutant"), ("b: delete !", "MissedMutant"),
                     ("c: replace * with +", "Timeout")),
            outcomes(("d: replace || with &&", "CaughtMutant"), ("e: with Ok(0)", "Unviable"),
                     ("f: replace / with %", "CaughtMutant"), ("g: replace == with !=", "MissedMutant")),
        ]

    def summary(self):
        return summarize("vm-policy", self.shards, commit=COMMIT, platform=PLATFORM)

    def test_command_scopes_build_and_test_to_the_declared_targets(self):
        argv = mutants_argv("vm-policy", "D:/out", jobs=2, shard="1/4")
        self.assertEqual(argv[:4], ["cargo", "mutants", "--no-shuffle", "-j"])
        self.assertEqual(argv[argv.index("--file") + 1], "crates/arxd/src/vm/policy.rs")
        self.assertEqual(argv[argv.index("--shard") + 1], "1/4")
        # Trailing `--` arguments reach only the test phase; the build would compile every target.
        self.assertNotIn("--", argv)
        self.assertEqual(argv[-3:], ["--cargo-arg=--locked", "--cargo-arg=--test", "--cargo-arg=vm_policy"])
        self.assertNotIn("-j", canonical_command("vm-policy"))
        for shard in ("4/4", "-1/4", "01/4", "0/0", "0/33", "1", "1/4/5"):
            with self.subTest(shard=shard), self.assertRaisesRegex(ValueError, "Shard"):
                mutants_argv("vm-policy", "out", shard=shard)
        with self.assertRaisesRegex(ValueError, "jobs"):
            mutants_argv("vm-policy", "out", jobs=0)
        with self.assertRaisesRegex(ValueError, "Unknown mutation scope"):
            mutants_argv("whole-core", "out")

    def test_summary_merges_shards_and_scores_caught_over_caught_plus_missed(self):
        summary = self.summary()
        self.assertEqual({key: summary[key] for key in ("total", "caught", "missed", "timeout", "unviable")},
                         {"total": 7, "caught": 3, "missed": 2, "timeout": 1, "unviable": 1})
        self.assertEqual(summary["score_percent"], 60.0)
        self.assertEqual(summary["missed_mutants"], ["b: delete !", "g: replace == with !="])
        self.assertEqual((summary["files"], summary["tests"], summary["shards"]),
                         (SCOPES["vm-policy"]["files"], ["vm_policy"], 2))
        self.assertEqual(read_summary(summary), summary)

    def test_score_rounds_to_hundredths_and_needs_a_judged_mutant(self):
        self.assertEqual(score_percent(2, 1), 66.67)
        self.assertEqual(score_percent(1, 0), 100.0)
        with self.assertRaisesRegex(ValueError, "undefined"):
            score_percent(0, 0)
        self.shards = [outcomes(("x", "Unviable"), ("y", "Timeout"))]
        with self.assertRaisesRegex(ValueError, "undefined"):
            self.summary()

    def test_incomplete_or_inconsistent_outcomes_are_refused(self):
        cases = {
            "Baseline did not pass": outcomes(("a", "CaughtMutant"), baseline="Failure"),
            "did not finish": outcomes(("a", "CaughtMutant"), end_time=None),
            "Expected cargo-mutants": outcomes(("a", "CaughtMutant"), cargo_mutants_version="27.0.0"),
            "missed total disagrees": outcomes(("a", "MissedMutant"), missed=0),
            "mutant totals disagree": outcomes(("a", "CaughtMutant"), total_mutants=2),
            "Unclassified": outcomes(("a", "Failure")),
        }
        for message, document in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                summarize("vm-policy", [document], commit=COMMIT, platform=PLATFORM)
        duplicate = outcomes(("a: delete !", "CaughtMutant"))
        with self.assertRaisesRegex(ValueError, "more than one outcome"):
            summarize("vm-policy", [duplicate, duplicate], commit=COMMIT, platform=PLATFORM)
        with self.assertRaisesRegex(ValueError, "Commit"):
            summarize("vm-policy", self.shards, commit="72cf3efa", platform=PLATFORM)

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
        }.items():
            with self.subTest(key), self.assertRaises(ValueError):
                read_summary({**summary, key: value})

    def test_metric_row_is_measured_with_explicit_scope_details(self):
        row = mutation_metric(self.summary())
        self.assertEqual((row["status"], row["value"], row["unit"], row["direction"], row["measured_at_commit"]),
                         ("measured", 60.0, "percent", "higher", COMMIT))
        self.assertEqual(row["details"]["scope"], "vm-policy")
        self.assertEqual(row["details"]["files"], ["crates/arxd/src/vm/policy.rs"])
        self.assertEqual(row["details"]["command"], canonical_command("vm-policy"))
        self.assertEqual((row["details"]["caught"], row["details"]["missed"]), (3, 2))
        pending = mutation_metric()
        self.assertEqual((pending["status"], pending["value"]), ("unmeasured", None))


if __name__ == "__main__":
    unittest.main()
