"""Read a nightly flake-sweep artifact into the scoreboard flake metric.

The hosted workflow runs three probes N=20 times and writes
``flake-sweep.json``. ``flake_count`` on the scoreboard is the number of
those probes that fail at least once and pass at least once. This module
does not write ``metrics/baseline.json``. A later reviewed run records the
first measured value.
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys

from ratchet import metric


SCHEMA = "arxcovo/flake-sweep/1"
N = 20
PROBE_NAMES = (
    "Hosted C13 cluster process activation",
    "Hosted A10 Linux executor qualification",
    "Hosted C16 live three-container acceptance",
)
PROBES = (
    (PROBE_NAMES[0], ("python3", "-I", "-B", "tools/ci/m3-c13/run.py"), 180),
    (PROBE_NAMES[1], ("python3", "-I", "-B", "tools/ci/m3-containers/executor-probe.py"), 120),
    (PROBE_NAMES[2], ("python3", "-I", "-B", "tools/ci/m3-containers/run.py", "--mode", "live"), 300),
)
ROOT = Path(__file__).resolve().parents[2]
READ_LIMIT = 65536
C13_FIRST = re.compile(r"^C13 first [A-Za-z0-9=_:.\- ]{1,160}$")
C13_LAUNCHER = re.compile(r"^C13 launcher refused \([A-Za-z][A-Za-z0-9]{0,40}\)$")
TOKEN = re.compile(r"[A-Za-z0-9-]{1,80}")
STORED = re.compile(r'^[A-Za-z0-9=_:.\-{} ",()]{1,200}$')
HEAD = re.compile(r"[0-9a-f]{40}")
RUN_ID = re.compile(r"[0-9]{1,20}")


def is_flaky(fail, passed):
    """A probe is flaky only when it both fails and passes at least once."""
    if type(fail) is not int or type(passed) is not int or fail < 0 or passed < 0:
        raise ValueError("counts")
    return fail >= 1 and passed >= 1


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


def json_line(line, prefix, limit):
    if not line.startswith(prefix) or len(line) > limit:
        return None
    try:
        data = json.loads(line[len(prefix):])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return data


def a10_signature(lines):
    category = None
    for line in lines:
        data = json_line(line, "A10 ", 8192)
        if data is None:
            continue
        event = data.get("event")
        if event == "result":
            value = data.get("first")
            if isinstance(value, str) and TOKEN.fullmatch(value):
                return value
            return None
        if event == "first" and category is None:
            value = data.get("category")
            if isinstance(value, str) and TOKEN.fullmatch(value):
                category = value
    return category


def c16_signature(lines):
    for line in lines:
        data = json_line(line, "C16 receipt ", 16384)
        if data is None:
            continue
        first = data.get("first")
        if isinstance(first, dict):
            phase = first.get("phase")
            category = first.get("category")
            if (isinstance(phase, str) and isinstance(category, str)
                    and TOKEN.fullmatch(phase) and TOKEN.fullmatch(category)):
                return json.dumps(
                    {"category": category, "phase": phase},
                    sort_keys=True, separators=(",", ":"),
                )
        return None
    return None


def fallback_signature(exit_code):
    if exit_code in (124, 137, 143):
        return "timeout"
    if exit_code > 128:
        return f"signal={exit_code - 128}"
    return f"exit={exit_code}"


def signature_for(name, exit_code, output):
    """Return one bounded failure signature, or None when the probe passed.

    Quarantined C13 exits 0. That pass contributes no signature. Raw output
    is never returned: only a recognized probe line, or a generic exit token.
    """
    if exit_code == 0:
        return None
    found = {
        PROBE_NAMES[0]: c13_signature,
        PROBE_NAMES[1]: a10_signature,
        PROBE_NAMES[2]: c16_signature,
    }[name](lines_of(output))
    return found or fallback_signature(exit_code)


def env_for(name, base):
    if name == PROBE_NAMES[1]:
        return {**base, "ARX_EXEC_QUALIFICATION_MODE": "build"}
    return dict(base)


def iteration_record(name, iteration, exit_code, output):
    if name not in PROBE_NAMES:
        raise ValueError("unknown probe")
    if type(iteration) is not int or not 1 <= iteration <= N:
        raise ValueError("iteration")
    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise ValueError("exit")
    return {
        "name": name,
        "iteration": iteration,
        "exit": exit_code,
        "signature": signature_for(name, exit_code, output),
    }


def summarize(iterations):
    signatures = []
    fail = 0
    for item in iterations:
        if item["pass"]:
            continue
        fail += 1
        if item["signature"] not in signatures:
            signatures.append(item["signature"])
    passed = len(iterations) - fail
    return fail, passed, is_flaky(fail, passed), signatures


def check_identity(head, run_id):
    if not isinstance(head, str) or HEAD.fullmatch(head) is None:
        raise ValueError("head")
    if not isinstance(run_id, str) or RUN_ID.fullmatch(run_id) is None:
        raise ValueError("run_id")


def reduce_rows(rows, *, head, run_id):
    check_identity(head, run_id)
    expected = [(iteration, name) for iteration in range(1, N + 1) for name in PROBE_NAMES]
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("probe iteration count")
    normalized = []
    for row, (iteration, name) in zip(rows, expected):
        if not isinstance(row, dict) or row.get("name") != name or row.get("iteration") != iteration:
            raise ValueError("iteration order")
        exit_code = row.get("exit")
        signature = row.get("signature")
        if type(exit_code) is not int or not 0 <= exit_code <= 255:
            raise ValueError("exit")
        if exit_code == 0:
            if signature is not None:
                raise ValueError("pass signature")
            passed = True
            signature = None
        else:
            if not isinstance(signature, str) or STORED.fullmatch(signature) is None:
                raise ValueError("failure signature")
            passed = False
        normalized.append({
            "name": name, "iteration": iteration, "pass": passed, "signature": signature,
        })
    cases = []
    for name in PROBE_NAMES:
        iterations = [item for item in normalized if item["name"] == name]
        fail, passed, flaky, signatures = summarize(iterations)
        cases.append({
            "name": name,
            "fail": fail,
            "pass": passed,
            "fail_once_pass_once": flaky,
            "signatures": signatures,
            "iterations": [
                {"iteration": item["iteration"], "pass": item["pass"], "signature": item["signature"]}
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


def parse_sweep(document):
    """Validate an artifact and recompute ``fail_once_pass_once`` from iterations."""
    if not isinstance(document, dict) or document.get("schema") != SCHEMA or document.get("workflow") != "flake-sweep":
        raise ValueError("sweep schema")
    if document.get("n") != N or document.get("os") != "ubuntu-24.04":
        raise ValueError("sweep scope")
    check_identity(document.get("head"), document.get("run_id"))
    cases = document.get("cases")
    if (not isinstance(cases, list) or len(cases) != len(PROBE_NAMES)
            or [case.get("name") if isinstance(case, dict) else None for case in cases] != list(PROBE_NAMES)):
        raise ValueError("cases")
    checked = []
    for case in cases:
        iterations = case.get("iterations")
        if not isinstance(iterations, list) or len(iterations) != N:
            raise ValueError("iterations")
        normalized = []
        for index, item in enumerate(iterations, start=1):
            if not isinstance(item, dict) or item.get("iteration") != index or type(item.get("pass")) is not bool:
                raise ValueError("iteration")
            signature = item.get("signature")
            if item["pass"]:
                if signature is not None:
                    raise ValueError("pass signature")
            elif not isinstance(signature, str) or STORED.fullmatch(signature) is None:
                raise ValueError("failure signature")
            normalized.append({"iteration": index, "pass": item["pass"], "signature": signature})
        fail, passed, flaky, signatures = summarize(normalized)
        if (case.get("fail") != fail or case.get("pass") != passed
                or case.get("fail_once_pass_once") is not flaky or case.get("signatures") != signatures):
            raise ValueError("case summary")
        checked.append({
            "name": case["name"],
            "fail": fail,
            "pass": passed,
            "fail_once_pass_once": flaky,
            "signatures": signatures,
            "iterations": normalized,
        })
    count = sum(case["fail_once_pass_once"] for case in checked)
    if type(document.get("fail_once_pass_once")) is not int or document["fail_once_pass_once"] != count:
        raise ValueError("fail_once_pass_once")
    return {
        "schema": SCHEMA,
        "workflow": "flake-sweep",
        "n": N,
        "os": "ubuntu-24.04",
        "head": document["head"],
        "run_id": document["run_id"],
        "fail_once_pass_once": count,
        "cases": checked,
    }


def flake_count_metric(document):
    """Return the measured ``flake_count`` row for a validated sweep."""
    parsed = parse_sweep(document)
    return metric(
        ("tests", "lower", None, "nightly test repeats"),
        parsed["fail_once_pass_once"],
        parsed["head"],
        details={
            "run_id": parsed["run_id"],
            "n": parsed["n"],
            "os": parsed["os"],
            "cases": [
                {
                    "name": case["name"],
                    "fail": case["fail"],
                    "pass": case["pass"],
                    "fail_once_pass_once": case["fail_once_pass_once"],
                }
                for case in parsed["cases"]
            ],
        },
    )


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
            f"signature={row['signature'] or '-'}",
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
