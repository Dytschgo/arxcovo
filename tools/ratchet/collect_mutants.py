"""Run a scoped cargo-mutants sweep and summarize its outcomes for the scoreboard."""

import argparse
from decimal import ROUND_HALF_EVEN, Decimal
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
CARGO_MUTANTS_VERSION = "27.1.0"
SUMMARY_SCHEMA = 1
MAX_OUTCOMES_BYTES = 32 * 1024 * 1024
MAX_SUMMARY_BYTES = 1024 * 1024
MAX_SHARDS = 32
# A scope is a fixed set of mutated files and the test targets that judge them.
# Changing a scope changes what its score means, so the reader rejects
# summaries whose recorded scope differs from the definition here.
SCOPES = {
    "vm-policy": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/policy.rs"],
        "tests": ["vm_policy"],
        "covers": "VM host resource fence: owner idle, CPU and RAM reserve, "
                  "disk cap, free-space floor and lease bounds",
    },
}
# cargo-mutants exit codes that still produce a complete measurement:
# all caught, some missed, some timed out. Baseline and usage failures do not.
MEASURED_EXITS = {0, 2, 3}
OUTCOME_COUNTS = {
    "CaughtMutant": "caught",
    "MissedMutant": "missed",
    "Timeout": "timeout",
    "Unviable": "unviable",
}
COUNTS = tuple(OUTCOME_COUNTS.values())
SHA = re.compile(r"[0-9a-f]{40}")
SHARD = re.compile(r"(0|[1-9][0-9]?)/([1-9][0-9]?)")
TARGET = re.compile(r"[0-9a-z_]+-[0-9a-z_]+-[0-9a-z_]+(-[0-9a-z_]+)?")


def scope_spec(scope):
    try:
        return SCOPES[scope]
    except KeyError:
        raise ValueError(f"Unknown mutation scope {scope!r}") from None


def mutants_argv(scope, output, *, jobs=1, shard=None):
    """The cargo-mutants command for a scope; the same argv runs locally and in CI."""
    spec = scope_spec(scope)
    if type(jobs) is not int or not 1 <= jobs <= 8:
        raise ValueError("cargo-mutants jobs must be 1 to 8")
    argv = ["cargo", "mutants", "--no-shuffle", "-j", str(jobs), "--test-package", spec["package"]]
    for path in spec["files"]:
        argv += ["--file", path]
    if shard is not None:
        match = SHARD.fullmatch(shard)
        if not match or int(match[1]) >= int(match[2]) or int(match[2]) > MAX_SHARDS:
            raise ValueError("Shard must be K/N with 0 <= K < N <= 32")
        argv += ["--shard", shard]
    # --cargo-arg reaches both the build and test phases; arguments after
    # `--` reach only the test phase, so the build would compile every target.
    argv += ["-o", str(output), "--cargo-arg=--locked"]
    for target in spec["tests"]:
        argv += ["--cargo-arg=--test", f"--cargo-arg={target}"]
    return argv


def canonical_command(scope):
    """Recorded with the score; omits the job count and output directory."""
    argv = mutants_argv(scope, "OUT")
    jobs = argv.index("-j")
    del argv[jobs:jobs + 2]
    return " ".join(argv)


def bounded_json(path, limit):
    with Path(path).open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds the {limit} byte read limit")
    return json.loads(data)


def count(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")
    return value


def read_outcomes(document):
    """Tally one cargo-mutants outcomes.json and cross-check its own totals."""
    if document.get("cargo_mutants_version") != CARGO_MUTANTS_VERSION:
        raise ValueError(f"Expected cargo-mutants {CARGO_MUTANTS_VERSION} outcomes")
    if document.get("end_time") is None:
        raise ValueError("cargo-mutants run did not finish")
    tally = dict.fromkeys(COUNTS, 0)
    missed, names, baselines = [], [], 0
    for outcome in document["outcomes"]:
        scenario, summary = outcome["scenario"], outcome["summary"]
        if scenario == "Baseline":
            if summary != "Success":
                raise ValueError(f"Baseline did not pass: {summary}")
            baselines += 1
            continue
        name = scenario["Mutant"]["name"]
        if type(name) is not str or not name:
            raise ValueError("Mutant outcome has no name")
        if summary not in OUTCOME_COUNTS:
            raise ValueError(f"Unclassified mutant outcome {summary!r}")
        tally[OUTCOME_COUNTS[summary]] += 1
        names.append(name)
        if summary == "MissedMutant":
            missed.append(name)
    if baselines != 1:
        raise ValueError("Expected exactly one passing baseline")
    for key in COUNTS:
        if count(document[key], key) != tally[key]:
            raise ValueError(f"outcomes.json {key} total disagrees with its outcomes")
    if count(document["total_mutants"], "total_mutants") != len(names) or document["success"] != 0:
        raise ValueError("outcomes.json mutant totals disagree with its outcomes")
    return tally, names, missed


def score_percent(caught, missed):
    if caught + missed == 0:
        raise ValueError("No caught or missed mutants: the score is undefined")
    ratio = Decimal(100 * caught) / Decimal(caught + missed)
    return float(ratio.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN))


def summarize(scope, documents, *, commit, platform):
    """Merge the outcomes of every shard of one sweep into a summary document."""
    spec = scope_spec(scope)
    if not SHA.fullmatch(commit):
        raise ValueError("Commit must be a full lowercase SHA-1")
    if not TARGET.fullmatch(platform):
        raise ValueError("Platform must be a Rust target triple")
    if not 1 <= len(documents) <= MAX_SHARDS:
        raise ValueError("Expected 1 to 32 shard outcome files")
    totals = dict.fromkeys(COUNTS, 0)
    seen, missed = set(), []
    for document in documents:
        tally, names, shard_missed = read_outcomes(document)
        if seen.intersection(names) or len(set(names)) != len(names):
            raise ValueError("A mutant appears in more than one outcome")
        seen.update(names)
        missed += shard_missed
        for key in COUNTS:
            totals[key] += tally[key]
    return {
        "schema_version": SUMMARY_SCHEMA,
        "scope": scope,
        "package": spec["package"],
        "files": spec["files"],
        "tests": spec["tests"],
        "commit": commit,
        "platform": platform,
        "cargo_mutants_version": CARGO_MUTANTS_VERSION,
        "command": canonical_command(scope),
        "shards": len(documents),
        "total": len(seen),
        **totals,
        "score_percent": score_percent(totals["caught"], totals["missed"]),
        "missed_mutants": sorted(missed),
    }


def read_summary(document):
    """Validate a summary against the current scope definition before scoring it."""
    if document.get("schema_version") != SUMMARY_SCHEMA:
        raise ValueError("Unsupported mutation summary schema version")
    spec = scope_spec(document.get("scope"))
    for key in ("package", "files", "tests"):
        if document.get(key) != spec[key]:
            raise ValueError(f"Mutation summary {key} differs from its scope definition")
    if document.get("cargo_mutants_version") != CARGO_MUTANTS_VERSION:
        raise ValueError(f"Expected a cargo-mutants {CARGO_MUTANTS_VERSION} summary")
    if document.get("command") != canonical_command(document["scope"]):
        raise ValueError("Mutation summary command differs from its scope definition")
    if not SHA.fullmatch(str(document.get("commit"))) or not TARGET.fullmatch(str(document.get("platform"))):
        raise ValueError("Mutation summary needs a full commit SHA and a target triple")
    totals = {key: count(document.get(key), key) for key in COUNTS}
    if count(document.get("total"), "total") != sum(totals.values()):
        raise ValueError("Mutation summary total disagrees with its counts")
    missed = document.get("missed_mutants")
    if not isinstance(missed, list) or len(missed) != totals["missed"]:
        raise ValueError("Mutation summary missed list disagrees with its count")
    if document.get("score_percent") != score_percent(totals["caught"], totals["missed"]):
        raise ValueError("Mutation summary score disagrees with its counts")
    count(document.get("shards"), "shards")
    return document


def run(scope, output, jobs, shard):
    version = subprocess.run(["cargo", "mutants", "--version"], cwd=ROOT, capture_output=True,
                             check=True, timeout=60).stdout.decode().split()
    if version[-1:] != [CARGO_MUTANTS_VERSION]:
        raise ValueError(f"Expected cargo-mutants {CARGO_MUTANTS_VERSION}, found {' '.join(version)}")
    status = subprocess.run(mutants_argv(scope, output, jobs=jobs, shard=shard), cwd=ROOT).returncode
    if status not in MEASURED_EXITS:
        raise ValueError(f"cargo-mutants exited {status} without a complete measurement")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sweep = commands.add_parser("run", help="run cargo-mutants for one scope")
    sweep.add_argument("--scope", required=True, choices=sorted(SCOPES))
    sweep.add_argument("--output", required=True, type=Path)
    sweep.add_argument("--jobs", type=int, default=1)
    sweep.add_argument("--shard")
    merge = commands.add_parser("summarize", help="merge shard outcomes.json files into a summary")
    merge.add_argument("--scope", required=True, choices=sorted(SCOPES))
    merge.add_argument("--commit", required=True)
    merge.add_argument("--platform", required=True)
    merge.add_argument("outcomes", nargs="+", type=Path)
    args = parser.parse_args()
    if args.action == "run":
        return run(args.scope, args.output, args.jobs, args.shard)
    documents = [bounded_json(path, MAX_OUTCOMES_BYTES) for path in args.outcomes]
    summary = summarize(args.scope, documents, commit=args.commit, platform=args.platform)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"Mutation measurement failed ({type(error).__name__}): {error}")
