"""Build a scoreboard snapshot or compare a PR with its base scoreboard."""

import argparse
from datetime import datetime, timezone
from decimal import Decimal
from html import escape
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from collect_ci import WINDOWS_SKIP_METRIC, collect_ci, timestamp, windows_skip_observation
from collect_mutants import MAX_SUMMARY_BYTES, bounded_json, read_summary
from collect_static import (
    ISSUE_WEIGHTS, clippy_count, command, issue_entries, known_issues, read_source, workspace_code,
)


SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]
ROADMAP = Path("docs/ROADMAP.md")
GUARDED = {
    "known_issue_weight": ("points", "lower", 0, "docs/ROADMAP.md"),
    "clippy_pedantic_warnings": ("warnings", "lower", 0, "cargo clippy (Windows MSVC)"),
    "unsafe_blocks": ("blocks", "lower", 0, "tracked Rust workspace source"),
    "rust_files_over_2000_lines": ("files", "lower", 0, "tracked Rust workspace source"),
}
CI_GUARDED = {
    WINDOWS_SKIP_METRIC: ("tests", "lower", 0, "GitHub Actions Windows Rust job logs"),
}
CI = {
    "ci_wall_p50_s": ("seconds", "lower", 60, "GitHub Actions main push CI"),
    "ci_wall_p90_s": ("seconds", "lower", 120, "GitHub Actions main push CI"),
    "ci_windows_rust_job_p50_s": ("seconds", "lower", 60, "GitHub Actions slowest Windows Rust shard per run"),
    "ci_windows_rust_job_p90_s": ("seconds", "lower", 120, "GitHub Actions slowest Windows Rust shard per run"),
    "ci_windows_rust_job_cancels": ("jobs", "lower", None, "GitHub Actions Windows Rust job sample"),
    "main_red_minutes_per_week": ("minutes/week", "lower", 30, "GitHub Actions main push CI"),
    **CI_GUARDED,
}
MUTATION = ("percent", "higher", 0, "cargo mutants")
MUTATION_PENDING = "Needs lane E safety-core mutation sweep"
# Row details that define what a metric measured. Values measured under
# different definitions are incomparable and are never scored against each other.
DEFINITIONS = {
    "mutation_score": ("scope", "package", "files", "tests", "platform", "cargo_mutants_version", "command"),
}
UNMEASURED = {
    "arxd_crash_free_hours": ("hours", "higher", "installed arxd service", "Needs G2 installed service"),
    "failed_ops_per_100": ("failures/100 operations", "lower", "operation journal", "Needs G2 installed service and journal sample"),
    "main_static_vm_uptime": ("percent", "higher", "external probe", "Needs G3 main static VM and external probe"),
    "flake_count": ("tests", "lower", "nightly test repeats", "Needs lane B nightly sweep"),
    "bug_to_fix_hours": ("hours", "lower", "bug report and merged PR", "Needs linked bug-report and fix timestamps"),
    "line_coverage": ("percent", "higher", "cargo llvm-cov", "Needs lane E nightly coverage"),
    "branch_coverage": ("percent", "higher", "cargo llvm-cov", "Needs lane E nightly coverage"),
    "dashboard_p95_ms": ("milliseconds", "lower", "dashboard latency probe", "Needs repeatable dashboard latency probe"),
    "clone_to_ready_seconds": ("seconds", "lower", "VM clone and readiness probe", "Needs G3 and lane F clone-to-ready probe"),
}


def metric(spec, value=None, revision=None, *, reason=None, details=None):
    unit, direction, noise_band, source = spec
    row = {
        "status": "unmeasured" if reason else "measured",
        "value": value,
        "unit": unit,
        "direction": direction,
        "noise_band": noise_band,
        "weight": 1,
        "source": source,
        "measured_at_commit": revision,
    }
    if reason:
        row["reason"] = reason
    if details is not None:
        row["details"] = details
    return row


def static_metrics(root, revision):
    issues = known_issues(read_source(root, root / ROADMAP))
    code, scanned = workspace_code(root)
    clippy, clippy_details = clippy_count(root)
    return {
        "known_issue_weight": metric(GUARDED["known_issue_weight"], issues.pop("value"), revision, details=issues),
        "clippy_pedantic_warnings": metric(GUARDED["clippy_pedantic_warnings"], clippy, revision, details=clippy_details),
        **{name: metric(GUARDED[name], value, revision, details={"files_scanned": scanned})
           for name, value in code.items()},
    }


def mutation_metric(summary=None):
    """The mutation score row; its details name the scope so it is never read as the whole core."""
    if summary is None:
        unit, direction, _, source = MUTATION
        return metric((unit, direction, None, source), reason=MUTATION_PENDING)
    summary = read_summary(summary)
    details = {key: summary[key] for key in (
        "scope", "package", "files", "tests", "platform", "cargo_mutants_version", "command",
        "total", "caught", "missed", "timeout", "unviable",
    )}
    if "lib_tests" in summary:
        details["lib_tests"] = summary["lib_tests"]
        details["lib_tests_passed"] = summary["lib_tests_passed"]
    details["score"] = "caught / (caught + missed); timeouts and unviable mutants excluded"
    return metric(MUTATION, summary["score_percent"], summary["commit"], details=details)


def snapshot(root, revision, as_of, mutation=None):
    ci_reason = None
    try:
        values, ci_details = collect_ci(revision, as_of)
    except ValueError as error:
        if str(error) not in {
            "CI history lacks the requested main revision or a completed pre-window run",
            "Requested main revision has no completed CI attempt as of the cutoff",
        }:
            raise
        values, ci_details = {}, {}
        ci_reason = str(error)
    rows = static_metrics(root, revision)
    for name, spec in CI.items():
        reason = ci_details.get(name, {}).get("reason", ci_reason)
        unit, direction, _, source = spec
        rows[name] = metric((unit, direction, None, source), reason=reason,
                            details=ci_details.get(name)) if reason else \
            metric(spec, values[name], revision, details=ci_details[name])
    rows.update({name: metric((unit, direction, None, source), reason=reason)
                 for name, (unit, direction, source, reason) in UNMEASURED.items()})
    rows["mutation_score"] = mutation_metric(mutation)
    return {"schema_version": SCHEMA_VERSION, "metrics": rows}


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("Expected a finite nonnegative metric number")
    return Decimal(str(value))


def signed_improvement(reference, observation):
    if reference["unit"] != observation["unit"] or reference["direction"] != observation["direction"]:
        raise ValueError("Incompatible metric unit or direction")
    delta = number(observation["value"]) - number(reference["value"])
    match reference["direction"]:
        case "higher":
            return delta
        case "lower":
            return -delta
        case _:
            raise ValueError("Invalid metric direction")


def incomparable(name, reference, observation):
    """Why two measured rows of a metric measure different things, or None.

    A row whose measurement definition (for mutation_score: scope, files,
    tests, platform, tool version and command) differs from, or is missing
    in, the other row is never compared: it counts as neither improvement
    nor regression.
    """
    keys = DEFINITIONS.get(name, ())
    rows = (reference.get("details"), observation.get("details"))
    for key in keys:
        if not all(isinstance(details, dict) and key in details for details in rows):
            return f"{key} is not recorded"
        if rows[0][key] != rows[1][key]:
            return f"{key} differs"
    return None


def excluded(reference, observations, names=None):
    """Measured metric pairs left out of a comparison because their definitions differ."""
    reasons = {}
    for name in reference if names is None else names:
        baseline, observed = reference.get(name), observations.get(name)
        if not baseline or not observed or baseline["status"] != "measured" or observed["status"] != "measured":
            continue
        reason = incomparable(name, baseline, observed)
        if reason:
            reasons[name] = reason
    return reasons


def compare(reference, observations, names=GUARDED):
    """Return numeric guard regressions outside their base noise bands."""
    regressions = []
    for name in names:
        baseline, observed = reference[name], observations[name]
        if baseline["status"] != "measured" or observed["status"] != "measured":
            raise ValueError(f"Guarded metric {name} needs two measurements")
        if incomparable(name, baseline, observed):
            continue
        improvement = signed_improvement(baseline, observed)
        if name != "known_issue_weight" and -improvement > number(baseline["noise_band"]):
            regressions.append(name)
    return regressions


def check_windows_skips(root, run_id, attempt):
    reference = load_snapshot(root / "metrics/baseline.json")
    observation = windows_skip_observation(run_id, attempt)
    skipped = observation["skipped"]
    if skipped is None:
        raise ValueError("Windows Rust job has no production nextest report")
    observed = {WINDOWS_SKIP_METRIC: metric(CI_GUARDED[WINDOWS_SKIP_METRIC], skipped)}
    regressions = compare(reference, observed, CI_GUARDED)
    reports = observation.get("shards", [observation])
    job_ids = ", ".join(str(report["job_id"]) for report in reports)
    print(f"{WINDOWS_SKIP_METRIC}: {reference[WINDOWS_SKIP_METRIC]['value']} -> {skipped} "
          f"(Windows job IDs {job_ids}, band 0, runnable NTFS tests omitted)")
    ignored = observation.get("rust_ignored")
    if ignored is None:
        print("Windows Rust ignores: unmeasured (missing, invalid or inconsistent nextest inventories)")
    else:
        print(f"Windows Rust ignores: {ignored} (discovered and excluded from ordinary nextest execution)")
    if regressions:
        print(f"Ratchet regressions: {', '.join(regressions)}", file=sys.stderr)
        return 1
    return 0


def compare_issues(base, head):
    changes = {
        "Newly recorded": [],
        "Closed": [],
        "Reopened": [],
        "Fixed record removed": [],
        "Severity raised": [],
        "Severity lowered": [],
    }
    for title in sorted(head.keys() - base.keys()):
        changes["Newly recorded"].append(f"{title} ({head[title] or 'Fixed'})")
    for title in sorted(base.keys() - head.keys()):
        if base[title] is None:
            changes["Fixed record removed"].append(title)
        else:
            changes["Closed"].append(f"{title} (entry removed, was {base[title]})")
    for title in sorted(base.keys() & head.keys()):
        before, after = base[title], head[title]
        if before == after:
            continue
        if before is None:
            changes["Reopened"].append(f"{title} ({after})")
        elif after is None:
            changes["Closed"].append(f"{title} (marked fixed)")
        else:
            label = "Severity raised" if ISSUE_WEIGHTS[after] > ISSUE_WEIGHTS[before] else "Severity lowered"
            changes[label].append(f"{title} ({before} -> {after})")
    return changes


def report_issue_changes(changes):
    lines = []
    for label, entries in changes.items():
        if not entries:
            continue
        lines.append(f"{label} ({len(entries)})")
        for entry in entries[:100]:
            title = "".join(char if char.isprintable() else " " for char in entry[:200])
            lines.append(f"  - {title}{'…' if len(entry) > 200 else ''}")
        if len(entries) > 100:
            lines.append(f"  … {len(entries) - 100} more")
    report = "\n".join(lines) or "No known-issue changes."
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        # Treat candidate titles as text rather than rendering their Markdown or HTML.
        with Path(summary).open("a", encoding="utf-8") as output:
            output.write(f"\n## Known-issue changes\n\n<pre>{escape(report)}</pre>\n")
    else:
        print(report)


def fitness(reference, observations):
    """Weighted sum of directional improvements normalized to a fixed reference."""
    score = Decimal(0)
    for name, baseline in reference.items():
        observed = observations.get(name)
        if baseline["status"] != "measured" or not observed or observed["status"] != "measured":
            continue
        if incomparable(name, baseline, observed):
            continue
        scale = max(number(baseline["value"]), 1)
        score += number(baseline["weight"]) * signed_improvement(baseline, observed) / scale
    return float(score)


def load_snapshot(path):
    path = path.absolute()
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Scoreboard path is a link or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Scoreboard must be a regular file")
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("Scoreboard JSON exceeds the 64 KiB read limit")
    document = json.loads(data)
    if (not isinstance(document, dict) or type(document.get("schema_version")) is not int
            or document["schema_version"] != SCHEMA_VERSION):
        raise ValueError("Unsupported scoreboard schema version")
    rows = document.get("metrics")
    if not isinstance(rows, dict) or not all(isinstance(row, dict) for row in rows.values()):
        raise ValueError("Scoreboard metrics must be objects keyed by metric ID")
    return rows


def verify_snapshot_revision(rows, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full Git commit SHA for the base snapshot")
    for name in GUARDED:
        if rows.get(name, {}).get("measured_at_commit") != revision:
            raise ValueError(f"Base snapshot metric {name} does not match {revision}")


def checkout_revision(root):
    revision = command(root, ["git", "rev-parse", "HEAD"]).decode().strip()
    if command(root, ["git", "status", "--porcelain", "--untracked-files=no"]):
        raise ValueError("Tracked files must match HEAD for a source measurement")
    return revision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    collect = commands.add_parser("collect", help="print a full baseline snapshot for this main checkout")
    collect.add_argument("--as-of", type=timestamp, help="UTC cutoff for GitHub Actions data")
    collect.add_argument("--mutation-summary", type=Path,
                         help="summary from collect_mutants.py; otherwise mutation_score is unmeasured")
    static = commands.add_parser("collect-static", help="print the four guarded metrics for a checkout")
    static.add_argument("--root", type=Path, default=ROOT)
    check = commands.add_parser("check", help="compare a checkout with a snapshot")
    check.add_argument("--root", type=Path, default=ROOT)
    check.add_argument("--base-root", type=Path, default=ROOT, help="checkout for the base ROADMAP")
    check.add_argument("--baseline", type=Path)
    check.add_argument("--base-sha", help="require the guarded rows to come from this commit")
    skip_check = commands.add_parser("check-windows-skips", help="compare a CI job log with the skip baseline")
    skip_check.add_argument("--run-id", type=int, required=True)
    skip_check.add_argument("--attempt", type=int, required=True)
    score = commands.add_parser("fitness", help="score a snapshot against a fixed reference")
    score.add_argument("reference", type=Path)
    score.add_argument("observation", type=Path)
    mutation = commands.add_parser("mutation", help="print the mutation_score row for a mutation summary")
    mutation.add_argument("summary", type=Path)
    args = parser.parse_args()
    if args.action == "fitness":
        reference, observed = load_snapshot(args.reference), load_snapshot(args.observation)
        print(fitness(reference, observed))
        for name, reason in excluded(reference, observed).items():
            print(f"{name}: incomparable ({reason}); excluded from fitness", file=sys.stderr)
        return 0
    if args.action == "mutation":
        print(json.dumps(mutation_metric(bounded_json(args.summary, MAX_SUMMARY_BYTES)), indent=2))
        return 0
    if args.action == "check-windows-skips":
        return check_windows_skips(ROOT, args.run_id, args.attempt)

    root = getattr(args, "root", ROOT).resolve(strict=True)
    revision = checkout_revision(root)
    if args.action == "collect":
        as_of = args.as_of or datetime.now(timezone.utc).replace(microsecond=0)
        mutation = args.mutation_summary and bounded_json(args.mutation_summary, MAX_SUMMARY_BYTES)
        print(json.dumps(snapshot(root, revision, as_of, mutation), indent=2))
        return 0
    if args.action == "collect-static":
        print(json.dumps({
            "schema_version": SCHEMA_VERSION,
            "metrics": static_metrics(root, revision),
        }, indent=2))
        return 0

    reference = load_snapshot(args.baseline or root / "metrics/baseline.json")
    base_root = args.base_root.resolve(strict=True)
    base_revision = checkout_revision(base_root)
    if args.base_sha and args.base_sha != base_revision:
        raise ValueError("Base checkout does not match the requested SHA")
    verify_snapshot_revision(reference, base_revision)
    changes = compare_issues(
        issue_entries(read_source(base_root, base_root / ROADMAP)),
        issue_entries(read_source(root, root / ROADMAP)),
    )
    report_issue_changes(changes)
    observed = static_metrics(root, revision)
    regressions = compare(reference, observed)
    if any(changes[label] for label in ("Reopened", "Fixed record removed", "Severity raised")):
        regressions.append("known_issue_entries")
    skipped = excluded(reference, observed, GUARDED)
    for name, row in observed.items():
        base = reference[name]
        print(f"{name}: {base['value']} -> {row['value']} (band {base['noise_band']})")
        if name in skipped:
            print(f"  incomparable ({skipped[name]}); not judged")
        if name == "known_issue_weight":
            print(f"  open entries defaulted to P3: {row['details']['defaulted']}")
    if regressions:
        print(f"Ratchet regressions: {', '.join(regressions)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Ratchet measurement failed ({type(error).__name__}): {error}")
