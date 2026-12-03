#!/usr/bin/env python3
"""SSH forced command limited to a run's private mailbox and clock samples."""

import argparse
import json
import math
import os
import re
import secrets
import signal
import sys
from itertools import islice
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from observer_files import Refused, directory, monotonic_ms, need, publish_noreplace, read_bounded

PUT = {"request": ("request.json", 256 * 1024), "started": ("started.json", 4096),
       "clock": ("clock.json", 16 * 1024)}
GET = {"armed": ("armed.sig", 64, 64), "capture": ("capture.bin", 65, 64 + 64 * 1024)}
RUN_ID = re.compile(r"[0-9a-f]{32}")
MAX_RUNS = 256
MAX_JSON_DEPTH = 32


def nesting_within(text, limit):
    """Whether objects and arrays nest at most `limit` deep, outside strings."""
    depth, in_string, escaped = 0, False, False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                return False
        elif char in "]}":
            depth -= 1
    return True


def strict_request(raw):
    """Decode request.json once, refusing ambiguity before any field is read."""
    def unique(pairs):
        names = [name for name, _ in pairs]
        need(len(set(names)) == len(names), "request.json: duplicate JSON key")
        return dict(pairs)

    def no_constant(_):
        raise Refused("request.json: non-finite number")

    def finite_float(token):
        value = float(token)
        need(math.isfinite(value), "request.json: non-finite number")
        return value

    try:
        text = raw.decode("utf-8")
        need(nesting_within(text, MAX_JSON_DEPTH), "request.json: nested too deeply")
        return json.loads(
            text,
            object_pairs_hook=unique,
            parse_constant=no_constant,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError):
        raise Refused("request.json: malformed JSON") from None


def fixture_targets(run):
    """Return the open-minimal target count, refusing any other request shape."""
    request = strict_request(read_bounded(run / "request.json", 256 * 1024, "request.json"))
    need(isinstance(request, dict), "request.json must be an object")
    need(request.get("profile") == "open-minimal", "live fixture profile required")
    targets = request.get("targets")
    need(isinstance(targets, list) and 1 <= len(targets) <= 128
         and all(isinstance(target, dict) for target in targets), "request.targets")
    return len(targets)


def fixture_entry(run, action, kind):
    match = re.fullmatch(r"(step|attempt|row)-([0-9]{3})", kind)
    if kind not in {"lease", "refusals"} and match is None:
        return None
    limit = fixture_targets(run)
    need(read_bounded(run / "started.json", 4096, "started.json"), "run has not started")
    if match:
        family, row = match.groups()
        need(1 <= limit <= 128 and int(row) < limit * (2 if family == "step" else 1), "fixture index")
        if action == "get" and family in {"step", "row"}:
            extension = "bin" if family == "step" else "json"
            return (f"{kind}.{extension}", 65 if family == "step" else 2, 4096)
        if action == "put" and family == "attempt":
            return (f"{kind}.json", 2, 4096)
    if action == "put" and kind == "lease":
        return ("lease-ready.json", 2, 4096)
    if action == "put" and kind == "refusals":
        return ("refusals.json", 2, 64 * 1024)
    raise Refused("fixture command not allowed")


def exchange(root, words):
    directory(root)
    if words == ["clock"]:
        print(monotonic_ms())
        return 0

    runs = root / "runs"
    if words == ["new"]:
        runs.mkdir(mode=0o700, exist_ok=True)
        directory(runs)
        need(len(list(islice(runs.iterdir(), MAX_RUNS))) < MAX_RUNS, "run retention limit reached")
        run_id = secrets.token_hex(16)
        run = runs / run_id
        run.mkdir(mode=0o700)
        (run / "out").mkdir(mode=0o700)
        print(run_id)
        return 0

    need(len(words) == 3 and RUN_ID.fullmatch(words[2]), "command or run ID not allowed")
    action, kind, run_id = words
    directory(runs)
    run = runs / run_id
    directory(run)
    fixture = fixture_entry(run, action, kind)
    if fixture and action == "put":
        name, minimum, limit = fixture
        data = sys.stdin.buffer.read(limit + 1)
        need(minimum <= len(data) <= limit, "invalid fixture record length")
        publish_noreplace(run / name, data)
        return 0
    if action == "put" and kind in PUT:
        name, limit = PUT[kind]
        if kind == "started":
            directory(run / "out")
            need(len(read_bounded(run / "out" / "armed.sig", 64, "armed.sig")) == 64,
                 "run has not been armed")
        elif kind == "clock":
            need(bool(read_bounded(run / "started.json", 4096, "started.json")), "run has not started")
        data = sys.stdin.buffer.read(limit + 1)
        need(0 < len(data) <= limit, f"{name}: invalid size")
        publish_noreplace(run / name, data)
        return 0
    if action == "get" and (kind in GET or fixture):
        name, minimum, limit = fixture or GET[kind]
        directory(run / "out")
        try:
            data = read_bounded(run / "out" / name, limit, name)
        except FileNotFoundError:
            return 3
        need(len(data) >= minimum, f"{name}: invalid size")
        sys.stdout.buffer.write(data)
        return 0
    raise Refused("command not allowed")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, default=Path.home() / "observer")
    args = cli.parse_args()
    original = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    try:
        need(len(original) <= 128, "command too long")
        os.umask(0o077)
        if hasattr(signal, "alarm"):
            signal.alarm(30)
        return exchange(args.root, original.split())
    except Refused as error:
        sys.stderr.write(f"observer_gate: refused: {error}\n")
    except OSError as error:
        sys.stderr.write(f"observer_gate: refused: {type(error).__name__}\n")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        sys.stderr.write("observer_gate: refused: invalid request\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
