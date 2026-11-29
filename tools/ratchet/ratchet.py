"""Build a scoreboard snapshot or compare a PR with its base scoreboard."""

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import json
import math
from pathlib import Path
import subprocess
import sys

from collect_ci import collect_ci, timestamp
from collect_static import clippy_count, command, known_issues, read_source, workspace_code


SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]
GUARDED = {
    "known_issue_weight": ("points", "lower", 0, "docs/ROADMAP.md"),
    "clippy_pedantic_warnings": ("warnings", "lower", 0, "cargo clippy (Windows MSVC)"),
    "unsafe_blocks": ("blocks", "lower", 0, "tracked Rust workspace source"),
    "rust_files_over_2000_lines": ("files", "lower", 0, "tracked Rust workspace source"),
}
CI = {
    "ci_wall_p50_s": ("seconds", "lower", 60, "GitHub Actions main push CI"),
    "ci_wall_p90_s": ("seconds", "lower", 120, "GitHub Actions main push CI"),
    "main_red_minutes_per_week": ("minutes/week", "lower", 30, "GitHub Actions main push CI"),
}
UNMEASURED = {
    "arxd_crash_free_hours": ("hours", "higher", "installed arxd service", "Needs G2 installed service"),
    "failed_ops_per_100": ("failures/100 operations", "lower", "operation journal", "Needs G2 installed service and journal sample"),
    "main_static_vm_uptime": ("percent", "higher", "external probe", "Needs G3 main static VM and external probe"),
    "flake_count": ("tests", "lower", "nightly test repeats", "Needs lane B nightly sweep"),
    "bug_to_fix_hours": ("hours", "lower", "bug report and merged PR", "Needs linked bug-report and fix timestamps"),
    "mutation_score": ("percent", "higher", "cargo mutants", "Needs lane E safety-core mutation sweep"),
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
    issues = known_issues(read_source(root, root / "docs/ROADMAP.md"))
    code, scanned = workspace_code(root)
    clippy, clippy_details = clippy_count(root)
    return {
        "known_issue_weight": metric(GUARDED["known_issue_weight"], issues.pop("value"), revision, details=issues),
        "clippy_pedantic_warnings": metric(GUARDED["clippy_pedantic_warnings"], clippy, revision, details=clippy_details),
        **{name: metric(GUARDED[name], value, revision, details={"files_scanned": scanned})
           for name, value in code.items()},
    }


def snapshot(root, revision, as_of):
    values, ci_details = collect_ci(revision, as_of)
    rows = static_metrics(root, revision)
    rows.update({name: metric(CI[name], value, revision, details=ci_details)
                 for name, value in values.items()})
    rows.update({name: metric((unit, direction, None, source), reason=reason)
                 for name, (unit, direction, source, reason) in UNMEASURED.items()})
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


def compare(reference, observations):
    """Return guarded metrics whose regression exceeds the base noise band."""
    regressions = []
    for name in GUARDED:
        baseline, observed = reference[name], observations[name]
        if baseline["status"] != "measured" or observed["status"] != "measured":
            raise ValueError(f"Guarded metric {name} needs two measurements")
        improvement = signed_improvement(baseline, observed)
        if -improvement > number(baseline["noise_band"]):
            regressions.append(name)
    return regressions


def fitness(reference, observations):
    """Weighted sum of directional improvements normalized to a fixed reference."""
    score = Decimal(0)
    for name, baseline in reference.items():
        observed = observations.get(name)
        if baseline["status"] != "measured" or not observed or observed["status"] != "measured":
            continue
        scale = max(number(baseline["value"]), 1)
        score += number(baseline["weight"]) * signed_improvement(baseline, observed) / scale
    return float(score)


def load_snapshot(path):
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("Scoreboard JSON exceeds the 64 KiB read limit")
    document = json.loads(data)
    if document["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Unsupported scoreboard schema version")
    return document["metrics"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    collect = commands.add_parser("collect", help="print a full baseline snapshot for this main checkout")
    collect.add_argument("--as-of", type=timestamp, help="UTC cutoff for GitHub Actions data")
    check = commands.add_parser("check", help="compare the checkout with a baseline file")
    check.add_argument("--baseline", type=Path, default=ROOT / "metrics/baseline.json")
    score = commands.add_parser("fitness", help="score a snapshot against a fixed reference")
    score.add_argument("reference", type=Path)
    score.add_argument("observation", type=Path)
    args = parser.parse_args()
    if args.action == "fitness":
        print(fitness(load_snapshot(args.reference), load_snapshot(args.observation)))
        return 0

    revision = command(ROOT, ["git", "rev-parse", "HEAD"]).decode().strip()
    if command(ROOT, ["git", "status", "--porcelain", "--untracked-files=no"]):
        raise ValueError("Tracked files must match HEAD for a source measurement")
    if args.action == "collect":
        as_of = args.as_of or datetime.now(timezone.utc).replace(microsecond=0)
        print(json.dumps(snapshot(ROOT, revision, as_of), indent=2))
        return 0

    reference = load_snapshot(args.baseline)
    observed = static_metrics(ROOT, revision)
    regressions = compare(reference, observed)
    for name, row in observed.items():
        base = reference[name]
        print(f"{name}: {base['value']} -> {row['value']} (band {base['noise_band']})")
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
