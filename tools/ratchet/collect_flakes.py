"""Read a nightly flake-sweep artifact into the scoreboard flake metric.

The hosted workflow runs C13, A10 and C16 N=20 times each and writes
``flake-sweep.json``. ``flake_count`` counts measured probes that both fail
and pass at least once. A launcher refusal is a diagnostic, not a pass or a
failure. A probe whose every iteration is a refusal is unmeasured, and the
metric is unmeasured when every probe is. This module does not write
``metrics/baseline.json``. A later reviewed run records the first measured
value.
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys

from ratchet import metric


SCHEMA = "arxcovo/flake-sweep/2"
LEGACY_SCHEMA = "arxcovo/flake-sweep/1"
N = 20
PROBES = (
    ("Hosted C13 cluster process activation", ("python3", "-I", "-B", "tools/ci/m3-c13/run.py"), 180),
    ("Hosted A10 Linux executor qualification", ("env", "ARX_EXEC_QUALIFICATION_MODE=build",
                                                "python3", "-I", "-B", "tools/ci/m3-containers/executor-probe.py"), 120),
    ("Hosted C16 live three-container acceptance", ("python3", "-I", "-B",
                                                   "tools/ci/m3-containers/run.py", "--mode", "live"), 300),
)
PROBE_NAMES = tuple(name for name, _, _ in PROBES)
READ_LIMIT = 65536
C13_FIRST = re.compile(r"^C13 first [A-Za-z0-9=_:.\- ]{1,160}$")
C13_LAUNCHER = re.compile(r"^C13 launcher refused \([A-Za-z][A-Za-z0-9]{0,40}\)$")
CONTAINER_LAUNCHER = re.compile(r"^(A10|C16) launcher refused \([A-Za-z0-9-]{1,80}\)$")
PHASE = re.compile(r"[a-z][a-z-]{0,39}")
CATEGORY = re.compile(r"[A-Za-z0-9-]{1,80}")
STORED = re.compile(r'^[A-Za-z0-9=_:.\-{} ",()]{1,200}$')
HEAD = re.compile(r"[0-9a-f]{40}")
RUN_ID = re.compile(r"[0-9]{1,20}")
UNMEASURED_REASON = "all probes unmeasured"


def is_flaky(fail, passed):
    """A probe is flaky only when it both fails and passes at least once."""
    if type(fail) is not int or type(passed) is not int or fail < 0 or passed < 0:
        raise ValueError("counts")
    return fail >= 1 and passed >= 1


def is_launcher_refusal(signature):
    return isinstance(signature, str) and (
        C13_LAUNCHER.fullmatch(signature) is not None or CONTAINER_LAUNCHER.fullmatch(signature) is not None
    )


def lines_of(output):
    if isinstance(output, bytes):
        output = output.decode("utf-8", "replace")
    if not isinstance(output, str):
        raise ValueError("probe output")
    return output.splitlines()[:400]


def c13_signature(lines):
    for line in lines:
        if C13_FIRST.fullmatch(line):
            return line
    for line in lines:
        if C13_LAUNCHER.fullmatch(line):
            return line
    return None


def container_signature(probe, lines):
    prefix = "A10 " if probe == "A10" else "C16 receipt "
    for line in lines:
        if not line.startswith(prefix) or len(line) > 12544:
            continue
        try:
            payload = json.loads(line[len(prefix):])
        except (ValueError, RecursionError):
            continue
        if not isinstance(payload, dict):
            continue
        if probe == "A10":
            first = payload if payload.get("event") == "first" else None
        else:
            first = payload.get("first") if payload.get("mode") == "live" else None
        if not isinstance(first, dict):
            continue
        phase, category = first.get("phase"), first.get("category")
        if (not isinstance(phase, str) or not PHASE.fullmatch(phase)
                or not isinstance(category, str) or not CATEGORY.fullmatch(category)):
            continue
        if probe == "A10":
            refused = phase == "launcher" or (phase == "stage" and category in {"role-collision", "unit-collision"})
        else:
            # C16 adds runner evidence after validating the host and build inputs.
            refused = phase == "setup" and (
                "runner" not in payload or category in {"arena-residue", "network-preexisting"}
            )
        if refused and category not in {"deadline", "phase-deadline", "TimeoutExpired"}:
            return f"{probe} launcher refused ({category})"
        return f"{probe} first phase={phase} category={category}"
    return None


def fallback_signature(exit_code):
    if exit_code in (124, 137, 143):
        return "timeout"
    if exit_code > 128:
        return f"signal={exit_code - 128}"
    return f"exit={exit_code}"


def signature_for(name, exit_code, output):
    """Return one bounded failure signature, or None when the probe passed.

    Quarantined C13 exits 0. That pass contributes no signature. A launcher
    refusal is still a signature so the diagnostic can be stored, and the
    caller excludes it from flake counts. Raw output is never returned.
    """
    if name not in PROBE_NAMES:
        raise ValueError("unknown probe")
    if exit_code == 0:
        return None
    lines = lines_of(output)
    if name == PROBE_NAMES[0]:
        found = c13_signature(lines)
    else:
        found = container_signature("A10" if name == PROBE_NAMES[1] else "C16", lines)
    if exit_code in (124, 137, 143) and is_launcher_refusal(found):
        return "timeout"
    return found or fallback_signature(exit_code)


def iteration_record(name, iteration, exit_code, output):
    if name not in PROBE_NAMES:
        raise ValueError("unknown probe")
    if type(iteration) is not int or not 1 <= iteration <= N:
        raise ValueError("iteration")
    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise ValueError("exit")
    signature = signature_for(name, exit_code, output)
    return {
        "name": name,
        "iteration": iteration,
        "exit": exit_code,
        "signature": signature,
        "refusal": exit_code != 0 and is_launcher_refusal(signature),
    }


def summarize(iterations):
    signatures = []
    diagnostics = []
    fail = 0
    passed = 0
    refused = 0
    for item in iterations:
        if item["pass"]:
            passed += 1
            continue
        if item["refusal"]:
            refused += 1
            if item["signature"] not in diagnostics:
                diagnostics.append(item["signature"])
            continue
        fail += 1
        if item["signature"] not in signatures:
            signatures.append(item["signature"])
    if fail + passed + refused != len(iterations):
        raise ValueError("counts")
    measured = refused != len(iterations)
    return fail, passed, refused, measured, measured and is_flaky(fail, passed), signatures, diagnostics


def check_identity(head, run_id):
    if not isinstance(head, str) or HEAD.fullmatch(head) is None:
        raise ValueError("head")
    if not isinstance(run_id, str) or RUN_ID.fullmatch(run_id) is None:
        raise ValueError("run_id")


def classify_iteration(exit_code, signature, refusal):
    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise ValueError("exit")
    if exit_code == 0:
        if signature is not None or refusal is not False:
            raise ValueError("pass signature")
        return True, False, None
    if not isinstance(signature, str) or STORED.fullmatch(signature) is None:
        raise ValueError("failure signature")
    expected = is_launcher_refusal(signature)
    if refusal is not expected:
        raise ValueError("refusal")
    return False, expected, signature


def reduce_rows(rows, *, head, run_id):
    check_identity(head, run_id)
    expected = [(iteration, name) for iteration in range(1, N + 1) for name in PROBE_NAMES]
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("probe iteration count")
    normalized = []
    for row, (iteration, name) in zip(rows, expected):
        if not isinstance(row, dict) or row.get("name") != name or row.get("iteration") != iteration:
            raise ValueError("iteration order")
        passed, refusal, signature = classify_iteration(
            row.get("exit"), row.get("signature"), row.get("refusal"),
        )
        normalized.append({
            "name": name,
            "iteration": iteration,
            "pass": passed,
            "refusal": refusal,
            "signature": signature,
        })
    cases = []
    for name in PROBE_NAMES:
        iterations = [item for item in normalized if item["name"] == name]
        fail, passed, refused, measured, flaky, signatures, diagnostics = summarize(iterations)
        cases.append({
            "name": name,
            "fail": fail,
            "pass": passed,
            "refused": refused,
            "measured": measured,
            "fail_once_pass_once": flaky,
            "signatures": signatures,
            "diagnostics": diagnostics,
            "iterations": [
                {
                    "iteration": item["iteration"],
                    "pass": item["pass"],
                    "refusal": item["refusal"],
                    "signature": item["signature"],
                }
                for item in iterations
            ],
        })
    return {
        "schema": SCHEMA,
        "workflow": "flake-sweep",
        "n": N,
        "os": "ubuntu-24.04",
        "head": head,
        "run_id": run_id,
        "fail_once_pass_once": sum(case["fail_once_pass_once"] for case in cases),
        "cases": cases,
    }


def checked_iteration(item, index):
    if not isinstance(item, dict) or item.get("iteration") != index:
        raise ValueError("iteration")
    passed = item.get("pass")
    refusal = item.get("refusal")
    signature = item.get("signature")
    if type(passed) is not bool or type(refusal) is not bool:
        raise ValueError("iteration")
    if passed:
        if signature is not None or refusal:
            raise ValueError("pass signature")
        return {"iteration": index, "pass": True, "refusal": False, "signature": None}
    if not isinstance(signature, str) or STORED.fullmatch(signature) is None:
        raise ValueError("failure signature")
    if refusal is not is_launcher_refusal(signature):
        raise ValueError("refusal")
    return {"iteration": index, "pass": False, "refusal": refusal, "signature": signature}


def parse_sweep(document):
    """Validate an artifact and recompute ``fail_once_pass_once`` from iterations."""
    if (not isinstance(document, dict) or document.get("schema") not in (SCHEMA, LEGACY_SCHEMA)
            or document.get("workflow") != "flake-sweep"):
        raise ValueError("sweep schema")
    schema = document["schema"]
    if document.get("n") != N or document.get("os") != "ubuntu-24.04":
        raise ValueError("sweep scope")
    check_identity(document.get("head"), document.get("run_id"))
    cases = document.get("cases")
    names = PROBE_NAMES if schema == SCHEMA else PROBE_NAMES[:1]
    if (not isinstance(cases, list)
            or [case.get("name") if isinstance(case, dict) else None for case in cases] != list(names)):
        raise ValueError("cases")
    checked = []
    for case in cases:
        iterations = case.get("iterations")
        if not isinstance(iterations, list) or len(iterations) != N:
            raise ValueError("iterations")
        normalized = [checked_iteration(item, index) for index, item in enumerate(iterations, start=1)]
        fail, passed, refused, measured, flaky, signatures, diagnostics = summarize(normalized)
        if (case.get("fail") != fail or case.get("pass") != passed or case.get("refused") != refused
                or case.get("measured") is not measured or case.get("fail_once_pass_once") is not flaky
                or case.get("signatures") != signatures or case.get("diagnostics") != diagnostics):
            raise ValueError("case summary")
        checked.append({
            "name": case["name"],
            "fail": fail,
            "pass": passed,
            "refused": refused,
            "measured": measured,
            "fail_once_pass_once": flaky,
            "signatures": signatures,
            "diagnostics": diagnostics,
            "iterations": normalized,
        })
    count = sum(case["fail_once_pass_once"] for case in checked)
    if type(document.get("fail_once_pass_once")) is not int or document["fail_once_pass_once"] != count:
        raise ValueError("fail_once_pass_once")
    return {
        "schema": schema,
        "workflow": "flake-sweep",
        "n": N,
        "os": "ubuntu-24.04",
        "head": document["head"],
        "run_id": document["run_id"],
        "fail_once_pass_once": count,
        "cases": checked,
    }


def case_details(case):
    return {
        "name": case["name"],
        "fail": case["fail"],
        "pass": case["pass"],
        "refused": case["refused"],
        "measured": case["measured"],
        "fail_once_pass_once": case["fail_once_pass_once"],
        "diagnostics": case["diagnostics"],
    }


def flake_count_metric(document):
    """Return the ``flake_count`` row for a validated sweep.

    The row is measured only when at least one probe has an iteration that
    is not a launcher refusal. Refusals stay in ``details`` and do not add
    to the value.
    """
    parsed = parse_sweep(document)
    details = {
        "run_id": parsed["run_id"],
        "n": parsed["n"],
        "os": parsed["os"],
        "cases": [case_details(case) for case in parsed["cases"]],
    }
    spec = ("tests", "lower", None, "nightly test repeats")
    if not any(case["measured"] for case in parsed["cases"]):
        return metric(spec, reason=UNMEASURED_REASON, details=details)
    return metric(spec, parsed["fail_once_pass_once"], parsed["head"], details=details)


def read_bounded(path):
    with path.open("rb") as source:
        return source.read(READ_LIMIT)


def load_sweep(path):
    data = path.read_bytes()
    if len(data) > READ_LIMIT:
        raise ValueError("Flake sweep JSON exceeds the 64 KiB read limit")
    return parse_sweep(json.loads(data.decode("utf-8")))


def write_sweep(path, document):
    parse_sweep(document)
    text = json.dumps(document, indent=2) + "\n"
    encoded = text.encode("utf-8")
    if len(encoded) > READ_LIMIT:
        raise ValueError("Flake sweep JSON exceeds the 64 KiB read limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(encoded)
    temporary.replace(path)


def run_identity():
    head = os.environ.get("GITHUB_SHA", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    check_identity(head, run_id)
    return head, run_id


def load_records(path):
    data = path.read_bytes()
    if len(data) > READ_LIMIT * 4:
        raise ValueError("iteration records exceed the read limit")
    rows = []
    for line in data.decode("utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    record = commands.add_parser("record", help="print one iteration record as JSON")
    record.add_argument("--name", required=True)
    record.add_argument("--iteration", type=int, required=True)
    record.add_argument("--exit", dest="exit_code", type=int, required=True)
    record.add_argument("--output-file", type=Path, required=True)
    reduce = commands.add_parser("reduce", help="write flake-sweep.json from iteration records")
    reduce.add_argument("--records", type=Path, required=True)
    reduce.add_argument("--output", type=Path, required=True)
    show = commands.add_parser("metric", help="print the flake_count scoreboard row")
    show.add_argument("artifact", type=Path)
    args = parser.parse_args(argv)
    if args.action == "record":
        row = iteration_record(args.name, args.iteration, args.exit_code, read_bounded(args.output_file))
        print(json.dumps(row, sort_keys=True), flush=True)
        print(
            f"iteration={row['iteration']} probe={row['name']} exit={row['exit']} "
            f"refusal={int(row['refusal'])} signature={row['signature'] or '-'}",
            file=sys.stderr,
        )
        return 0
    if args.action == "reduce":
        head, run_id = run_identity()
        write_sweep(args.output, reduce_rows(load_records(args.records), head=head, run_id=run_id))
        return 0
    print(json.dumps(flake_count_metric(load_sweep(args.artifact)), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        sys.exit(f"Flake sweep failed ({type(error).__name__}): {error}")
