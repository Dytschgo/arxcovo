"""Run a scoped cargo-mutants sweep and summarize its outcomes for the scoreboard."""

import argparse
from decimal import ROUND_HALF_EVEN, Decimal
import json
from pathlib import Path
import re
import subprocess
import sys

try:
    from collect_static import BLOCK_DELIMITER, RUST_TOKEN
except ModuleNotFoundError:  # `python -I` leaves the script directory off sys.path.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from collect_static import BLOCK_DELIMITER, RUST_TOKEN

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
        "shards": 6,
    },
    "public-egress": {
        "package": "arxd",
        "files": ["crates/arxd/src/vm/public_egress.rs"],
        "tests": ["vm_public_egress", "vm_public_egress_policy"],
        # Source lines (1-based) inside items or blocks compiled only for
        # another platform than the sweep's x86_64 Windows target. Their
        # mutants would build unchanged and count as missed. cargo-mutants
        # names repeat across platform variants of one function, so the
        # exclusion is by line, and `check_inactive` refuses a sweep unless
        # every listed line still lies in such a gated block.
        "inactive_lines": [1404, 1427, 1459, 1536, 1541, 1582],
        "covers": "Static VM egress fence: policy grammar and fingerprint, frozen "
                  "deny tables, CIDR fencing, per-flow matcher, route and uplink "
                  "checks, per-VM mode binding, binary qualification, admission, "
                  "and Windows and shared policy and executable custody",
        "shards": 12,
    },
}
# The cfg the sweep platform (x86_64-pc-windows-msvc) compiles with. Any other
# name or key, such as `test`, `feature` or `debug_assertions`, is unknown, so
# a predicate that depends on it is never treated as inactive.
SWEEP_CFG_NAMES = {"windows": True, "unix": False}
SWEEP_CFG_VALUES = {
    "target_arch": "x86_64",
    "target_os": "windows",
    "target_family": "windows",
    "target_env": "msvc",
    "target_vendor": "pc",
    "target_pointer_width": "64",
    "target_endian": "little",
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
PACKAGE_ARG = re.compile(r"--package=([0-9A-Za-z_-]+)(@[0-9A-Za-z.+-]+)?")
MUTANT_LIST = "scope-mutants.json"


def scope_spec(scope):
    try:
        return SCOPES[scope]
    except KeyError:
        raise ValueError(f"Unknown mutation scope {scope!r}") from None


def scope_filters(spec):
    """The mutated files and the inactive-line exclusion; the sweep and the listing share them."""
    argv = [arg for path in spec["files"] for arg in ("--file", path)]
    if spec.get("inactive_lines"):
        (path,) = spec["files"]
        lines = "|".join(str(line) for line in spec["inactive_lines"])
        # cargo-mutants matches --exclude-re against the `--list` name `PATH:LINE:COL: ...`.
        argv += ["--exclude-re", f"^{re.escape(path)}:({lines}):"]
    return argv


def rust_tokens(text):
    """Significant Rust tokens as (is_literal, text, offset).

    Comments and whitespace are dropped and every string, raw string and char
    literal is one opaque token, so nothing inside them reads as syntax.
    """
    offset = 0
    while offset < len(text):
        token = RUST_TOKEN.match(text, offset)
        start, offset = offset, token.end()
        if token["raw"]:
            terminator = '"' + token["hashes"]
            end = text.find(terminator, offset)
            if end < 0:
                raise ValueError("Unterminated Rust raw string")
            offset = end + len(terminator)
            yield True, text[start:offset], start
        elif token["block"]:
            depth = 1
            for delimiter in BLOCK_DELIMITER.finditer(text, offset):
                depth += 1 if delimiter[0] == "/*" else -1
                if not depth:
                    offset = delimiter.end()
                    break
            else:
                raise ValueError("Unterminated Rust block comment")
        elif not (token["line"] or token["space"]):
            yield bool(token["quoted"] or token["char"]), token[0], start


def cfg_value(tokens):
    """Kleene value of a cfg predicate on the sweep platform: True, False or None (unknown)."""
    def predicate(index):
        literal, name, _ = tokens[index]
        if literal:
            raise ValueError("cfg predicate name expected")
        following = tokens[index + 1][1] if index + 1 < len(tokens) else None
        if name in ("all", "any", "not") and following == "(":
            values, index = [], index + 2
            while tokens[index][1] != ")":
                value, index = predicate(index)
                values.append(value)
                if tokens[index][1] == ",":
                    index += 1
                elif tokens[index][1] != ")":
                    raise ValueError("cfg list separator expected")
            index += 1
            if name == "not":
                if len(values) != 1:
                    raise ValueError("cfg not() takes one predicate")
                return (None if values[0] is None else not values[0]), index
            if name == "all":
                return (False if False in values else None if None in values else True), index
            return (True if True in values else None if None in values else False), index
        if following == "=":
            literal, value, _ = tokens[index + 2]
            if not literal or not value.startswith('"'):
                raise ValueError("cfg value must be a string")
            expected = SWEEP_CFG_VALUES.get(name)
            return (None if expected is None else value == f'"{expected}"'), index + 3
        return SWEEP_CFG_NAMES.get(name), index + 1

    try:
        value, end = predicate(0)
    except (IndexError, ValueError):
        return None
    return value if end == len(tokens) else None


def cfg_blocks(source):
    """Every brace block as (open offset, close offset, cfg predicates applying to it).

    Outer `#[cfg(..)]` attributes apply to the next `{` at their own bracket
    depth unless a `;` or `,` there, or the close of their parentheses, ends
    the item first; an inner `#![cfg(..)]` applies to its enclosing block, or
    at file level to the whole file (the first entry). Unbalanced delimiters
    and unterminated comments, literals or attributes refuse.
    """
    tokens = list(rust_tokens(source))
    blocks, stack, pending, depth, module = [], [], [], 0, []
    index = 0
    while index < len(tokens):
        literal, value, offset = tokens[index]
        if not literal and value == "#":
            inner = index + 1 < len(tokens) and tokens[index + 1][1] == "!"
            start = index + (2 if inner else 1)
            if start < len(tokens) and tokens[start][1] == "[":
                level, end = 0, start
                while True:
                    if end >= len(tokens):
                        raise ValueError("Unterminated Rust attribute")
                    if not tokens[end][0] and tokens[end][1] in "([":
                        level += 1
                    elif not tokens[end][0] and tokens[end][1] in ")]":
                        level -= 1
                        if not level:
                            break
                    end += 1
                body = tokens[start + 1:end]
                if body and body[0][1] == "cfg":
                    if len(body) < 3 or body[1][1] != "(" or body[-1][1] != ")":
                        raise ValueError("Malformed cfg attribute")
                    gate = body[2:-1]
                    if inner:
                        (stack[-1][1] if stack else module).append(gate)
                    else:
                        pending.append((depth, gate))
                index = end + 1
                continue
        if not literal:
            if value in "([":
                depth += 1
            elif value in ")]":
                # An attribute inside parentheses (a parameter or field) ends with them.
                depth -= 1
                pending = [(level, gate) for level, gate in pending if level <= depth]
            elif value in ";,":
                pending = [(level, gate) for level, gate in pending if level < depth]
            elif value == "{":
                stack.append((offset, [gate for level, gate in pending if level == depth], depth))
                pending = []
            elif value == "}":
                if not stack:
                    raise ValueError("Unbalanced Rust braces")
                opened, gates, level = stack.pop()
                if level != depth:
                    raise ValueError("Unbalanced Rust delimiters")
                blocks.append((opened, offset, gates))
                pending = []
        index += 1
    if stack or depth:
        raise ValueError("Unbalanced Rust delimiters")
    # A file-level `#![cfg(..)]` gates the whole module: a block around the file.
    return [(-1, len(source), module), *blocks]


def inactive_gate(source, line):
    """The cfg predicate that excludes 1-based `line` from the sweep build, or None.

    The whole line must lie inside a brace block one of whose cfg predicates
    is definitely false on the sweep platform. Unknown or true predicates,
    and lines outside any such block, give None.
    """
    lines = source.split("\n")
    if not 1 <= line <= len(lines):
        return None
    start = sum(len(text) + 1 for text in lines[:line - 1])
    end = start + len(lines[line - 1])
    for opened, closed, gates in cfg_blocks(source):
        if opened < start and end <= closed:
            for gate in gates:
                if cfg_value(gate) is False:
                    return "".join(token for _, token, _ in gate)
    return None


def check_inactive(spec, root=ROOT):
    """Refuse an exclusion line that is not provably compiled out of the sweep build."""
    for line in spec.get("inactive_lines", ()):
        (path,) = spec["files"]
        source = (Path(root) / path).read_text(encoding="utf-8")
        if inactive_gate(source, line) is None:
            raise ValueError(f"{path}:{line} is not in an inactive-platform block; update the scope")


def matrix(scope, root=ROOT):
    """Workflow matrices: one job per shard of each selected scope, and one summary per scope."""
    scopes = sorted(SCOPES) if scope == "all" else [scope]
    for name in scopes:
        check_inactive(scope_spec(name), root)
    return {
        "shards": {"include": [{"scope": name, "shard": index, "shards": SCOPES[name]["shards"]}
                               for name in scopes for index in range(SCOPES[name]["shards"])]},
        "scopes": {"include": [{"scope": name, "shards": SCOPES[name]["shards"]} for name in scopes]},
    }


def mutants_argv(scope, output, *, jobs=1, shard=None):
    """The cargo-mutants command for a scope; the same argv runs locally and in CI."""
    spec = scope_spec(scope)
    if type(jobs) is not int or not 1 <= jobs <= 8:
        raise ValueError("cargo-mutants jobs must be 1 to 8")
    argv = ["cargo", "mutants", "--no-shuffle", "-j", str(jobs), "--test-package", spec["package"]]
    argv += scope_filters(spec)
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


def list_argv(scope):
    """List every mutant of a scope, unsharded, so a summary can prove full coverage."""
    spec = scope_spec(scope)
    return ["cargo", "mutants", "--list", "--json", "--no-shuffle", "--test-package", spec["package"],
            *scope_filters(spec)]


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


def in_scope(spec, mutant):
    """A mutant record (listed or tested) belongs to the scope's package and files."""
    name, path = mutant.get("name"), mutant.get("file")
    return (mutant.get("package") == spec["package"] and path in spec["files"]
            and type(name) is str and name.startswith(f"{path}:"))


def read_mutant_list(scope, document):
    """Names, in cargo-mutants order, of every mutant the scope defines."""
    spec = scope_spec(scope)
    if not isinstance(document, list) or not document:
        raise ValueError("Mutant list must be a nonempty JSON array")
    if not all(isinstance(mutant, dict) and in_scope(spec, mutant) for mutant in document):
        raise ValueError(f"Mutant list has a mutant outside scope {scope}")
    names = [mutant["name"] for mutant in document]
    if len(set(names)) != len(names):
        raise ValueError("Mutant list repeats a mutant")
    return names


def phase_argv(spec, phase):
    """The cargo arguments after the package that cargo-mutants runs for a phase of this scope."""
    tests = [arg for target in spec["tests"] for arg in ("--test", target)]
    match phase:
        case "Build":
            return ["test", "--no-run", "--verbose", "--locked", *tests]
        case "Test":
            return ["test", "--verbose", "--locked", *tests]
        case _:
            raise ValueError(f"Unexpected cargo-mutants phase {phase!r}")


# cargo-mutants 27.1.0 records a failed process as `Failure(i32)` (process.rs `Exit`).
EXIT_CODE_MIN, EXIT_CODE_MAX = -2**31, 2**31 - 1


def phase_status(status):
    """Classify a recorded cargo-mutants 27.1.0 `Exit`; anything but a definite exit is None."""
    if status in ("Success", "Timeout"):
        return status
    if isinstance(status, dict) and list(status) == ["Failure"] and type(status["Failure"]) is int:
        if not EXIT_CODE_MIN <= status["Failure"] <= EXIT_CODE_MAX:
            raise ValueError("Outcome phase exit code is outside cargo-mutants' signed 32-bit range")
        if status["Failure"] != 0:
            return "Failure"
    return None


# The exact phases and process results cargo-mutants 27.1.0 records for each
# verdict it reaches (outcome.rs `summary`). A verdict is trusted only when its
# recorded phases produce it; the baseline must build and pass its tests.
VERDICT_PHASES = {
    "Baseline": {(("Build", "Success"), ("Test", "Success"))},
    "CaughtMutant": {(("Build", "Success"), ("Test", "Failure"))},
    "MissedMutant": {(("Build", "Success"), ("Test", "Success"))},
    "Unviable": {(("Build", "Failure"),)},
    "Timeout": {(("Build", "Timeout"),), (("Build", "Success"), ("Test", "Timeout"))},
}


def check_phases(spec, outcome, verdict):
    """The outcome's recorded cargo runs are the scope's exact Build and Test and produce `verdict`."""
    phases = outcome.get("phase_results")
    if not isinstance(phases, list) or not phases:
        raise ValueError("Outcome has no recorded cargo phases")
    for result in phases:
        argv = result.get("argv") if isinstance(result, dict) else None
        if not isinstance(argv, list) or len(argv) < 2 or not all(type(arg) is str for arg in argv):
            raise ValueError("Outcome phase has no argv")
        if re.split(r"[\\/]", argv[0])[-1] not in ("cargo", "cargo.exe"):
            raise ValueError("Outcome phase did not run cargo")
        packages = [arg for arg in argv[1:] if arg.startswith("--package")]
        rest = [arg for arg in argv[1:] if not arg.startswith("--package")]
        package = len(packages) == 1 and PACKAGE_ARG.fullmatch(packages[0])
        if not package or package[1] != spec["package"] or rest != phase_argv(spec, result.get("phase")):
            raise ValueError("Outcome phase command differs from the scope's package and test targets")
    recorded = tuple((result["phase"], phase_status(result.get("process_status"))) for result in phases)
    if recorded not in VERDICT_PHASES[verdict]:
        raise ValueError(f"{verdict} outcome is not backed by its recorded Build and Test phases")


def read_outcomes(scope, document):
    """Tally one cargo-mutants outcomes.json of a scope and cross-check its own totals."""
    spec = scope_spec(scope)
    if not isinstance(document, dict) or not isinstance(document.get("outcomes"), list):
        raise ValueError("outcomes.json must be an object with an outcomes list")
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
            check_phases(spec, outcome, "Baseline")
            baselines += 1
            continue
        mutant = scenario["Mutant"]
        if not isinstance(mutant, dict) or not in_scope(spec, mutant):
            raise ValueError(f"Mutant outcome is outside scope {scope}")
        name = mutant["name"]
        if summary not in OUTCOME_COUNTS:
            raise ValueError(f"Unclassified mutant outcome {summary!r}")
        check_phases(spec, outcome, summary)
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


def shard_slice(names, index, count):
    """cargo-mutants 27.1.0 default (slice) sharding: contiguous chunks of ceil(total / N)."""
    size = -(-len(names) // count)
    return names[index * size:(index + 1) * size]


def summarize(scope, shards, mutant_lists, *, commit, platform):
    """Merge the outcomes of every shard of one sweep into a summary document.

    `shards` pairs each shard label `K/N` (`0/1` for an unsharded run) with its
    outcomes.json. `mutant_lists` holds the scope's unsharded mutant list as
    recorded by each shard; they must agree. Together the shards must cover
    that list exactly: each shard holds its own slice and every mutant once.
    """
    spec = scope_spec(scope)
    if not SHA.fullmatch(commit):
        raise ValueError("Commit must be a full lowercase SHA-1")
    if not TARGET.fullmatch(platform):
        raise ValueError("Platform must be a Rust target triple")
    if not mutant_lists:
        raise ValueError("Expected the scope's mutant list")
    listed = read_mutant_list(scope, mutant_lists[0])
    if any(read_mutant_list(scope, other) != listed for other in mutant_lists[1:]):
        raise ValueError("Shards recorded different mutant lists")
    labels = []
    for label, _ in shards:
        match = SHARD.fullmatch(label) if type(label) is str else None
        if not match or int(match[1]) >= int(match[2]) or int(match[2]) > MAX_SHARDS:
            raise ValueError("Shard must be K/N with 0 <= K < N <= 32")
        labels.append((int(match[1]), int(match[2])))
    if not labels or len({count for _, count in labels}) != 1:
        raise ValueError("Every shard must name the same shard count")
    shard_count = labels[0][1]
    if sorted(index for index, _ in labels) != list(range(shard_count)):
        raise ValueError(f"Expected each of the {shard_count} shards exactly once")
    totals = dict.fromkeys(COUNTS, 0)
    missed = []
    for (index, _), (_, document) in zip(labels, shards):
        tally, names, shard_missed = read_outcomes(scope, document)
        expected = shard_slice(listed, index, shard_count)
        if len(names) != len(expected) or set(names) != set(expected):
            raise ValueError(f"Shard {index}/{shard_count} outcomes differ from its slice of the scope's mutants")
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
        "shards": shard_count,
        "total": len(listed),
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
    if not 1 <= count(document.get("shards"), "shards") <= MAX_SHARDS:
        raise ValueError("Mutation summary shard count is out of range")
    return document


def run(scope, output, jobs, shard):
    check_inactive(scope_spec(scope))
    version = subprocess.run(["cargo", "mutants", "--version"], cwd=ROOT, capture_output=True,
                             check=True, timeout=60).stdout.decode().split()
    if version[-1:] != [CARGO_MUTANTS_VERSION]:
        raise ValueError(f"Expected cargo-mutants {CARGO_MUTANTS_VERSION}, found {' '.join(version)}")
    # Record the scope's full unsharded mutant list beside this shard's
    # outcomes, so the summary can prove the shards cover it exactly.
    listing = subprocess.run(list_argv(scope), cwd=ROOT, capture_output=True, check=True, timeout=600).stdout
    if len(listing) > MAX_OUTCOMES_BYTES:
        raise ValueError(f"Mutant list exceeds the {MAX_OUTCOMES_BYTES} byte read limit")
    read_mutant_list(scope, json.loads(listing))
    Path(output).mkdir(parents=True, exist_ok=True)
    (Path(output) / MUTANT_LIST).write_bytes(listing)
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
    merge = commands.add_parser("summarize", help="merge every shard's outcomes.json into a summary")
    merge.add_argument("--scope", required=True, choices=sorted(SCOPES))
    merge.add_argument("--commit", required=True)
    merge.add_argument("--platform", required=True)
    merge.add_argument("--mutants", required=True, action="append", type=Path,
                       help=f"a shard's {MUTANT_LIST}; repeat for every shard")
    merge.add_argument("--shard", required=True, action="append", nargs=2, metavar=("K/N", "OUTCOMES"),
                       help="a shard label and its outcomes.json; repeat for every shard (0/1 if unsharded)")
    plan = commands.add_parser("matrix", help="print the workflow matrices as GitHub output lines")
    plan.add_argument("--scope", required=True, choices=["all", *sorted(SCOPES)])
    args = parser.parse_args()
    if args.action == "matrix":
        for name, value in matrix(args.scope).items():
            print(f"{name}={json.dumps(value, separators=(',', ':'))}")
        return 0
    if args.action == "run":
        return run(args.scope, args.output, args.jobs, args.shard)
    shards = [(label, bounded_json(path, MAX_OUTCOMES_BYTES)) for label, path in args.shard]
    lists = [bounded_json(path, MAX_OUTCOMES_BYTES) for path in args.mutants]
    summary = summarize(args.scope, shards, lists, commit=args.commit, platform=args.platform)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"Mutation measurement failed ({type(error).__name__}): {error}")
