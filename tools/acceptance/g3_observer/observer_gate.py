#!/usr/bin/env python3
"""SSH forced command limited to a run's private mailbox and clock samples."""

import argparse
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
    if action == "get" and kind in GET:
        name, minimum, limit = GET[kind]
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
    return 2


if __name__ == "__main__":
    sys.exit(main())
