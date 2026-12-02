"""Read a nightly flake-sweep artifact into the scoreboard flake metric.

The hosted workflow runs C13, A10 and C16 N=20 times each and writes
``flake-sweep.json``. A separate Windows job builds the arxd library test
binary once, repeats two journey tests N=20 times, and writes
``flake-sweep-windows.json``. ``flake_count`` counts measured probes that
both fail and pass at least once, excluding deterministic repeat failures.
Refusals and iterations without confirmed cleanup are excluded.
After unconfirmed cleanup, later iterations of that probe
are unmeasured. This module does not write
``metrics/baseline.json``. A later reviewed run records the first measured
value.
"""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from ratchet import metric


SCHEMA = "arxcovo/flake-sweep/4"
DISPOSITION_SCHEMA = "arxcovo/flake-sweep/3"
THREE_PROBE_SCHEMA = "arxcovo/flake-sweep/2"
LEGACY_SCHEMA = "arxcovo/flake-sweep/1"
WINDOWS_SCHEMA = "arxcovo/flake-sweep-windows/1"
WINDOWS_OS = "windows-latest"
N = 20
PROBES = (
    ("Hosted C13 cluster process activation", ("python3", "-I", "-B", "tools/ci/m3-c13/run.py"), 180),
    ("Hosted A10 Linux executor qualification", ("env", "ARX_EXEC_QUALIFICATION_MODE=build",
                                                "python3", "-I", "-B", "tools/ci/m3-containers/executor-probe.py"), 120),
    ("Hosted C16 live three-container acceptance", ("python3", "-I", "-B",
                                                   "tools/ci/m3-containers/run.py", "--mode", "live"), 300),
)
WINDOWS_PROBES = (
    ("Windows journey closed_and_opted_in_foreground_use_the_same_native_two_golden_ledger",
     "mcp::vm::selected_test::journey::closed_and_opted_in_foreground_use_the_same_native_two_golden_ledger",
     60),
    ("Windows journey closed_admission_withdraws_witness_and_settles_exact_owner_stop",
     "mcp::vm::selected_test::journey::closed_admission_withdraws_witness_and_settles_exact_owner_stop",
     45),
)
PROBE_NAMES = tuple(name for name, _, _ in PROBES)
WINDOWS_PROBE_NAMES = tuple(name for name, _, _ in WINDOWS_PROBES)
A10_PREFLIGHT_ENDPOINT = "A10 first=endpoint phase=preflight-setup"
JOURNEY_LEDGER = "journey.rs:202 interrupted cleanup-unconfirmed"
JOURNEY_LEDGER_STATE = "journey.rs:202 interrupted"
JOURNEY_STOP = "journey.rs:855 Elapsed"
TEST_BINARY = re.compile(r"arxd-[0-9a-f]{16}(?:\.exe)?")
READ_LIMIT = 65536
C13_FIRST = re.compile(r"^C13 first [A-Za-z0-9=_:.\- ]{1,160}$")
C13_LAUNCHER = re.compile(r"^C13 launcher refused \([A-Za-z][A-Za-z0-9]{0,40}\)$")
C13_CLEAN = re.compile(r"C13 teardown fixture=(?:removed|absent) roles_removed=[0-9]{1,2} "
                       r"roles_retained=0 roles_unknown=0 seconds=[0-9]{1,4}\.[0-9]{3}")
CONTAINER_LAUNCHER = re.compile(r"^(A10|C16) launcher refused \([A-Za-z0-9-]{1,80}\)$")
PHASE = re.compile(r"[a-z][a-z-]{0,39}")
CATEGORY = re.compile(r"[A-Za-z0-9-]{1,80}")
STORED = re.compile(r'^[A-Za-z0-9=_:.\-{} ",()]{1,200}$')
HEAD = re.compile(r"[0-9a-f]{40}")
RUN_ID = re.compile(r"[0-9]{1,20}")
UNMEASURED_REASON = "all probes unmeasured"
TIMEOUT_EXITS = {124, 137, 143}
A10_COLLISIONS = {"role-collision", "unit-collision", "fixture-collision"}
C16_COLLISIONS = {"arena-residue", "network-preexisting"}
COLLISIONS = ({f"A10 launcher refused ({category})" for category in A10_COLLISIONS}
              | {f"C16 launcher refused ({category})" for category in C16_COLLISIONS})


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


def json_records(lines, prefix):
    for line in lines:
        if not line.startswith(prefix) or len(line) > 12544:
            continue
        try:
            payload = json.loads(line[len(prefix):])
        except (ValueError, RecursionError):
            continue
        if isinstance(payload, dict):
            yield payload


def container_signature(probe, lines):
    prefix = "A10 " if probe == "A10" else "C16 receipt "
    for payload in json_records(lines, prefix):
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
            refused = phase == "launcher" or (phase == "stage" and category in A10_COLLISIONS)
        else:
            # C16 adds runner evidence after validating the host and build inputs.
            refused = phase == "setup" and (
                "runner" not in payload or category in C16_COLLISIONS
            )
        if refused and category not in {"deadline", "phase-deadline", "TimeoutExpired"}:
            return f"{probe} launcher refused ({category})"
        if probe == "A10" and phase == "preflight-setup" and category == "endpoint":
            # Same category during build-setup stays on the generic key.
            return A10_PREFLIGHT_ENDPOINT
        signature = f"{probe} first phase={phase} category={category}"
        diagnostic = payload.get("setup_os_error")
        if probe == "C16" and phase == "setup" and isinstance(diagnostic, dict):
            errno, source, line = (diagnostic.get(key) for key in ("errno", "source", "line"))
            if type(errno) is int and 0 < errno <= 4095:
                signature += f" errno={errno}"
            if source in ("run.py", "isolation.py", "fixture.py") and type(line) is int and 0 < line <= 99999:
                signature += f" source={source}:{line}"
        return signature
    return None


def cleanup_confirmed(name, output):
    lines = lines_of(output)
    if name == PROBE_NAMES[0]:
        teardowns = [line for line in lines if line.startswith("C13 teardown ")]
        return len(teardowns) == 1 and C13_CLEAN.fullmatch(teardowns[0]) is not None
    if name == PROBE_NAMES[1]:
        results = [row for row in json_records(lines, "A10 ") if row.get("event") == "result"]
        mode = "build"
    else:
        results = list(json_records(lines, "C16 receipt "))
        mode = "live"
    return len(results) == 1 and results[0].get("mode") == mode and results[0].get("cleanup") == "confirmed"


PANIC_AT = re.compile(r"panicked at \S*journey\.rs:(?P<line>\d+)(?!\d):\d+:\s*$")
LEDGER_LEFT = re.compile(r'left:\s+(?:"interrupted"|String\("interrupted"\))')
LEDGER_RIGHT = re.compile(r'right:\s+(?:"succeeded"|String\("succeeded"\))')
PANIC_END = ("thread ", "note: run with", "test ", "failures:")


def panic_message(lines, line_no, *, through_right):
    """Return one panic's payload, excluding earlier and later log lines.

    Rust prints ``panicked at path:line:col:`` and then the panic message.
    The ledger assertion message ends at its ``right:`` line. The owner-stop
    expect message is the single line under that header.
    """
    for index, row in enumerate(lines):
        found = PANIC_AT.search(row)
        if found is None or int(found.group("line")) != line_no:
            continue
        message = []
        for later in lines[index + 1:]:
            if later.strip() == "" or later.startswith(PANIC_END):
                break
            message.append(later)
            if through_right and re.match(r"\s*right:", later):
                break
        if not through_right:
            return message[0] if message else ""
        return "\n".join(message)
    return None


def journey_signature(name, lines):
    """Return the known journey key, never a raw panic row or path."""
    if name == WINDOWS_PROBE_NAMES[0]:
        message = panic_message(lines, 202, through_right=True)
        if message and LEDGER_LEFT.search(message) and LEDGER_RIGHT.search(message):
            if "cleanup_unconfirmed" in message:
                return JOURNEY_LEDGER
            return JOURNEY_LEDGER_STATE
        return None
    if name == WINDOWS_PROBE_NAMES[1]:
        message = panic_message(lines, 855, through_right=False)
        if (message
                and "closed-admission stop did not settle" in message
                and re.search(r"\bElapsed\b|deadline has elapsed", message)):
            return JOURNEY_STOP
    return None


def fallback_signature(exit_code):
    if exit_code in TIMEOUT_EXITS:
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
    if name not in PROBE_NAMES and name not in WINDOWS_PROBE_NAMES:
        raise ValueError("unknown probe")
    if exit_code == 0:
        return None
    lines = lines_of(output)
    if name == PROBE_NAMES[0]:
        found = c13_signature(lines)
    elif name in WINDOWS_PROBE_NAMES:
        found = journey_signature(name, lines)
    else:
        found = container_signature("A10" if name == PROBE_NAMES[1] else "C16", lines)
    if exit_code in TIMEOUT_EXITS and is_launcher_refusal(found):
        return "timeout"
    return found or fallback_signature(exit_code)


def iteration_record(name, iteration, exit_code, output):
    if name not in PROBE_NAMES and name not in WINDOWS_PROBE_NAMES:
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


def summarize(iterations, *, include_disposition):
    counts = dict.fromkeys(("pass", "fail", "refused", "contaminated", "unmeasured"), 0)
    signatures, diagnostics = [], []
    for item in iterations:
        disposition = item.get("disposition", "sampled")
        if (disposition == "unmeasured") != bool(counts["contaminated"]):
            raise ValueError("contamination order")
        signature = item["signature"]
        if disposition == "unmeasured":
            counts["unmeasured"] += 1
        elif disposition == "contaminated":
            counts["contaminated"] += 1
            diagnostics.append("contaminated: " + signature)
        elif item["pass"]:
            counts["pass"] += 1
        elif item["refusal"]:
            counts["refused"] += 1
            if signature not in diagnostics:
                diagnostics.append(signature)
        else:
            counts["fail"] += 1
            if signature not in signatures:
                signatures.append(signature)
    if not include_disposition:
        del counts["contaminated"], counts["unmeasured"]
    summary = {
        **counts,
        "measured": bool(counts["pass"] or counts["fail"]),
        "fail_once_pass_once": is_flaky(counts["fail"], counts["pass"]),
        "signatures": signatures,
        "diagnostics": diagnostics,
    }
    if include_disposition:
        repeat_failure = (counts["pass"] == 1 and counts["fail"] == len(iterations) - 1
                          and iterations[0]["pass"] and len(signatures) == 1)
        summary["repeat_failure"] = repeat_failure
        if repeat_failure:
            summary["fail_once_pass_once"] = False
    return summary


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


def reduce_rows(rows, *, head, run_id, probes=None, schema=None, os_name=None):
    check_identity(head, run_id)
    probes = PROBE_NAMES if probes is None else probes
    schema = SCHEMA if schema is None else schema
    os_name = "ubuntu-24.04" if os_name is None else os_name
    expected = [(iteration, name) for iteration in range(1, N + 1) for name in probes]
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("probe iteration count")
    by_probe = {name: [] for name in probes}
    for row, (iteration, name) in zip(rows, expected):
        if not isinstance(row, dict) or row.get("name") != name or row.get("iteration") != iteration:
            raise ValueError("iteration order")
        disposition = row.get("disposition", "sampled")
        if disposition == "sampled":
            passed, refusal, signature = classify_iteration(row.get("exit"), row.get("signature"), row.get("refusal"))
        else:
            passed, refusal, signature = False, row.get("refusal"), row.get("signature")
        by_probe[name].append(checked_iteration({
            "iteration": iteration,
            "pass": passed,
            "refusal": refusal,
            "signature": signature,
            "disposition": disposition,
        }, iteration, include_disposition=True))
    cases = [
        {
            "name": name,
            **summarize(iterations, include_disposition=True),
            "iterations": iterations,
        }
        for name, iterations in by_probe.items()
    ]
    return {
        "schema": schema,
        "workflow": "flake-sweep",
        "n": N,
        "os": os_name,
        "head": head,
        "run_id": run_id,
        "fail_once_pass_once": sum(case["fail_once_pass_once"] for case in cases),
        "repeat_failure_count": sum(case["repeat_failure"] for case in cases),
        "cases": cases,
    }


def checked_iteration(item, index, *, include_disposition):
    if not isinstance(item, dict) or item.get("iteration") != index:
        raise ValueError("iteration")
    passed = item.get("pass")
    refusal = item.get("refusal")
    signature = item.get("signature")
    if type(passed) is not bool or type(refusal) is not bool:
        raise ValueError("iteration")
    disposition = item.get("disposition", "sampled")
    if include_disposition:
        if disposition not in ("sampled", "contaminated", "unmeasured") or "disposition" not in item:
            raise ValueError("disposition")
    elif "disposition" in item:
        raise ValueError("legacy disposition")
    if disposition == "contaminated":
        if passed or refusal or not isinstance(signature, str) or STORED.fullmatch(signature) is None:
            raise ValueError("contaminated signature")
    elif passed or disposition == "unmeasured":
        if signature is not None or refusal or (passed and disposition == "unmeasured"):
            raise ValueError("pass signature")
    elif not isinstance(signature, str) or STORED.fullmatch(signature) is None:
        raise ValueError("failure signature")
    elif refusal is not is_launcher_refusal(signature):
        raise ValueError("refusal")
    checked = {"iteration": index, "pass": passed, "refusal": refusal, "signature": signature}
    if include_disposition:
        checked["disposition"] = disposition
    return checked


def parse_windows_sweep(document):
    """Validate the Windows journey artifact without mixing it into Ubuntu history."""
    if (not isinstance(document, dict)
            or document.get("schema") != WINDOWS_SCHEMA
            or document.get("workflow") != "flake-sweep"):
        raise ValueError("sweep schema")
    if document.get("n") != N or document.get("os") != WINDOWS_OS:
        raise ValueError("sweep scope")
    check_identity(document.get("head"), document.get("run_id"))
    cases = document.get("cases")
    if (not isinstance(cases, list)
            or [case.get("name") if isinstance(case, dict) else None for case in cases]
            != list(WINDOWS_PROBE_NAMES)):
        raise ValueError("cases")
    checked = []
    recorded_flakes = 0
    for case in cases:
        iterations = case.get("iterations")
        if not isinstance(iterations, list) or len(iterations) != N:
            raise ValueError("iterations")
        normalized = [
            checked_iteration(item, index, include_disposition=True)
            for index, item in enumerate(iterations, start=1)
        ]
        summary = summarize(normalized, include_disposition=True)
        if any(type(case.get(key)) is not type(value) or case[key] != value for key, value in summary.items()):
            raise ValueError("case summary")
        recorded_flakes += summary["fail_once_pass_once"]
        checked.append({"name": case["name"], **summary, "iterations": normalized})
    if (type(document.get("fail_once_pass_once")) is not int
            or document["fail_once_pass_once"] != recorded_flakes):
        raise ValueError("fail_once_pass_once")
    repeat_count = sum(case["repeat_failure"] for case in checked)
    if (type(document.get("repeat_failure_count")) is not int
            or document["repeat_failure_count"] != repeat_count):
        raise ValueError("repeat_failure_count")
    return {
        "schema": WINDOWS_SCHEMA,
        "workflow": "flake-sweep",
        "n": N,
        "os": WINDOWS_OS,
        "head": document["head"],
        "run_id": document["run_id"],
        "fail_once_pass_once": recorded_flakes,
        "repeat_failure_count": repeat_count,
        "cases": checked,
    }


def parse_sweep(document):
    """Validate an artifact and reclassify cleanup-aware historical sweeps."""
    if isinstance(document, dict) and document.get("schema") == WINDOWS_SCHEMA:
        return parse_windows_sweep(document)
    if (not isinstance(document, dict)
            or document.get("schema") not in (SCHEMA, DISPOSITION_SCHEMA, THREE_PROBE_SCHEMA, LEGACY_SCHEMA)
            or document.get("workflow") != "flake-sweep"):
        raise ValueError("sweep schema")
    schema = document["schema"]
    has_disposition = schema in (SCHEMA, DISPOSITION_SCHEMA)
    if document.get("n") != N or document.get("os") != "ubuntu-24.04":
        raise ValueError("sweep scope")
    check_identity(document.get("head"), document.get("run_id"))
    cases = document.get("cases")
    names = PROBE_NAMES[:1] if schema == LEGACY_SCHEMA else PROBE_NAMES
    if (not isinstance(cases, list)
            or [case.get("name") if isinstance(case, dict) else None for case in cases] != list(names)):
        raise ValueError("cases")
    checked = []
    recorded_flakes = 0
    for case in cases:
        iterations = case.get("iterations")
        if not isinstance(iterations, list) or len(iterations) != N:
            raise ValueError("iterations")
        normalized = [
            checked_iteration(item, index, include_disposition=has_disposition)
            for index, item in enumerate(iterations, start=1)
        ]
        summary = summarize(normalized, include_disposition=has_disposition)
        expected = summary
        if schema == DISPOSITION_SCHEMA:
            expected = dict(summary, fail_once_pass_once=is_flaky(summary["fail"], summary["pass"]))
            del expected["repeat_failure"]
        if any(type(case.get(key)) is not type(value) or case[key] != value for key, value in expected.items()):
            raise ValueError("case summary")
        recorded_flakes += expected["fail_once_pass_once"]
        checked.append({
            "name": case["name"],
            **summary,
            "iterations": normalized,
        })
    if (type(document.get("fail_once_pass_once")) is not int
            or document["fail_once_pass_once"] != recorded_flakes):
        raise ValueError("fail_once_pass_once")
    result = {
        "schema": SCHEMA if has_disposition else schema,
        "workflow": "flake-sweep",
        "n": N,
        "os": "ubuntu-24.04",
        "head": document["head"],
        "run_id": document["run_id"],
        "fail_once_pass_once": sum(case["fail_once_pass_once"] for case in checked),
        "cases": checked,
    }
    if has_disposition:
        repeat_count = sum(case["repeat_failure"] for case in checked)
        if schema == SCHEMA and (type(document.get("repeat_failure_count")) is not int
                                 or document["repeat_failure_count"] != repeat_count):
            raise ValueError("repeat_failure_count")
        result["repeat_failure_count"] = repeat_count
    return result


def case_details(case):
    return {
        "name": case["name"],
        "fail": case["fail"],
        "pass": case["pass"],
        "refused": case["refused"],
        "contaminated": case.get("contaminated", 0),
        "unmeasured": case.get("unmeasured", 0),
        "measured": case["measured"],
        "fail_once_pass_once": case["fail_once_pass_once"],
        "repeat_failure": case.get("repeat_failure", False),
        "signatures": case["signatures"],
        "diagnostics": case["diagnostics"],
    }


def flake_count_metric(document):
    """Return the ``flake_count`` row for a validated sweep.

    The row is measured when at least one probe has a valid pass or failure.
    """
    parsed = parse_sweep(document)
    details = {
        "run_id": parsed["run_id"],
        "n": parsed["n"],
        "os": parsed["os"],
        "repeat_failure_count": parsed.get("repeat_failure_count", 0),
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


def checked_test_binary(path):
    """Accept only the arxd library-test harness under target/debug/deps."""
    if not isinstance(path, Path):
        path = Path(path)
    try:
        info = path.lstat()
    except OSError as error:
        raise ValueError("test binary") from error
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("test binary")
    if getattr(info, "st_file_attributes", 0) & reparse:
        raise ValueError("test binary")
    if path.parent.name != "deps" or path.parent.parent.name != "debug":
        raise ValueError("test binary")
    if TEST_BINARY.fullmatch(path.name) is None:
        raise ValueError("test binary")
    return path


def run_bounded(argv, seconds):
    """Run one already-built test until it exits or the sweep bound kills it."""
    env = os.environ.copy()
    env["RUST_BACKTRACE"] = "0"
    with tempfile.TemporaryFile() as log:
        try:
            completed = subprocess.run(
                argv, stdout=log, stderr=subprocess.STDOUT, timeout=seconds, check=False, env=env,
            )
            code = completed.returncode
        except subprocess.TimeoutExpired:
            code = 124
        if type(code) is not int:
            code = 1
        elif code < 0:
            code = 128 - code
        if not 0 <= code <= 255:
            code = 1
        log.seek(0)
        return code, log.read(READ_LIMIT)


def run_windows_sweep(*, head, run_id, binary):
    check_identity(head, run_id)
    binary = checked_test_binary(binary)
    stopped = set()
    rows = []
    for iteration in range(1, N + 1):
        for name, selector, seconds in WINDOWS_PROBES:
            if name in stopped:
                row = {"name": name, "iteration": iteration, "disposition": "unmeasured",
                       "signature": None, "refusal": False}
            else:
                code, output = run_bounded(
                    [os.fspath(binary), selector, "--exact", "--color", "never", "--nocapture"],
                    seconds,
                )
                row = iteration_record(name, iteration, code, output)
                # A finished assertion stays a sample. A killed hang stops that test.
                if code in TIMEOUT_EXITS:
                    stopped.add(name)
                    row.update(disposition="contaminated", refusal=False,
                               signature=row["signature"] or "timeout")
            rows.append(row)
            report_iteration(row)
    return reduce_rows(
        rows, head=head, run_id=run_id, probes=WINDOWS_PROBE_NAMES,
        schema=WINDOWS_SCHEMA, os_name=WINDOWS_OS,
    )


def run_probe(argv, seconds):
    with tempfile.TemporaryFile() as log:
        completed = subprocess.run(
            ["timeout", "--signal=TERM", "--kill-after=15s", f"{seconds}s", *argv],
            stdout=log, stderr=subprocess.STDOUT, check=False,
        )
        code = completed.returncode
        log.seek(0)
        return code if code >= 0 else 128 - code, log.read(READ_LIMIT)


def report_iteration(row):
    print(
        f"iteration={row['iteration']} probe={row['name']} exit={row.get('exit', '-')} "
        f"disposition={row.get('disposition', 'sampled')} refusal={int(row['refusal'])} "
        f"signature={row['signature'] or '-'}",
        file=sys.stderr,
        flush=True,
    )


def run_sweep(*, head, run_id):
    check_identity(head, run_id)
    stopped = set()
    rows = []
    for iteration in range(1, N + 1):
        for name, argv, seconds in PROBES:
            if name in stopped:
                row = {"name": name, "iteration": iteration, "disposition": "unmeasured",
                       "signature": None, "refusal": False}
            else:
                code, output = run_probe(argv, seconds)
                row = iteration_record(name, iteration, code, output)
                if (code in TIMEOUT_EXITS or row["signature"] in COLLISIONS
                        or not cleanup_confirmed(name, output)):
                    stopped.add(name)
                    row.update(disposition="contaminated", refusal=False,
                               signature=row["signature"] or "cleanup-unconfirmed")
            rows.append(row)
            report_iteration(row)
    return reduce_rows(rows, head=head, run_id=run_id)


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
    sweep = commands.add_parser("sweep", help="run the hosted probes and write flake-sweep.json")
    sweep.add_argument("--output", type=Path, required=True)
    windows = commands.add_parser("sweep-windows", help="repeat the Windows journey tests")
    windows.add_argument("--binary", type=Path, required=True)
    windows.add_argument("--output", type=Path, required=True)
    commands.add_parser("list-windows-journeys", help="print the Windows sweep test identities")
    show = commands.add_parser("metric", help="print the flake_count scoreboard row")
    show.add_argument("artifact", type=Path)
    args = parser.parse_args(argv)
    if args.action == "list-windows-journeys":
        for _, selector, _ in WINDOWS_PROBES:
            print(f"arxd {selector}")
        return 0
    if args.action == "record":
        row = iteration_record(args.name, args.iteration, args.exit_code, read_bounded(args.output_file))
        print(json.dumps(row, sort_keys=True), flush=True)
        report_iteration(row)
        return 0
    if args.action == "reduce":
        head, run_id = run_identity()
        write_sweep(args.output, reduce_rows(load_records(args.records), head=head, run_id=run_id))
        return 0
    if args.action == "sweep":
        head, run_id = run_identity()
        write_sweep(args.output, run_sweep(head=head, run_id=run_id))
        return 0
    if args.action == "sweep-windows":
        head, run_id = run_identity()
        write_sweep(args.output, run_windows_sweep(head=head, run_id=run_id, binary=args.binary))
        return 0
    print(json.dumps(flake_count_metric(load_sweep(args.artifact)), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        sys.exit(f"Flake sweep failed ({type(error).__name__}): {error}")
