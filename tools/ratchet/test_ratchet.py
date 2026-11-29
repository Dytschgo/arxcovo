from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from collect_ci import ci_metrics, nearest_rank
from collect_static import count_pedantic, known_issues, pedantic_lints, unsafe_blocks, workspace_code
from ratchet import GUARDED, compare, fitness, metric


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

        def run(number, end, status="success", *, attempt=1, seconds=60):
            return {
                "id": 100 + number, "run_number": number, "run_attempt": attempt,
                "status": "completed", "conclusion": status,
                "run_started_at": (end - timedelta(seconds=seconds)).isoformat(),
                "updated_at": end.isoformat(),
            }

        rows = [run(n, start - timedelta(hours=30 - n)) for n in range(1, 21)]
        rows += [
            run(21, start - timedelta(minutes=10), "failure"),
            run(21, start + timedelta(minutes=30), attempt=2),
            run(22, start + timedelta(minutes=70), "failure"),  # Older than 23.
            run(23, start + timedelta(minutes=60)),
            run(24, now - timedelta(minutes=15), "cancelled", seconds=180),
            run(25, now + timedelta(minutes=1)),
        ]
        values, ids = ci_metrics(rows, now)
        self.assertEqual(values, {
            "ci_wall_p50_s": 60, "ci_wall_p90_s": 60, "main_red_minutes_per_week": 45,
        })
        self.assertEqual(ids, list(range(124, 104, -1)))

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


if __name__ == "__main__":
    unittest.main()
