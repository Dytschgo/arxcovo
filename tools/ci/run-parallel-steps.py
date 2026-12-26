"""Run one named group of independent test commands from parallel-steps.json in parallel.

Usage: python -I -B tools/ci/run-parallel-steps.py GROUP [--jobs N]

Each task gets its own empty TMP/TEMP/TMPDIR. A task with `"temp": "runner"` gets it under
RUNNER_TEMP, any other task under the ordinary temp directory, where its CI step had it. The
exit code is 0 only if every task of the group ran and passed. A unittest task that ran no
tests fails.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("parallel-steps.json")
RAN = re.compile(rb"^Ran ([1-9]\d*) tests? in ", re.MULTILINE)
# What GitHub Actions wraps around a `shell: pwsh` step.
PWSH = "$ErrorActionPreference = 'stop'\n%s\nif (Test-Path -LiteralPath variable:\\LASTEXITCODE) { exit $LASTEXITCODE }"


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError(f"duplicate key in {[key for key, _ in pairs]}")
    return dict(pairs)


def load(text):
    """Return {group: [task, ...]}; refuse anything that could drop a task unnoticed."""
    manifest = json.loads(text, object_pairs_hook=unique)
    tasks, groups = manifest["tasks"], manifest["groups"]
    for key, task in tasks.items():
        run = task.get("run")
        if set(task) - {"name", "run", "pwsh", "env", "temp"} or not task.get("name") or ("run" in task) == ("pwsh" in task):
            raise ValueError(f"task {key}: needs a name, one of run or pwsh, and only known keys")
        if "run" in task and not (isinstance(run, list) and run and all(isinstance(arg, str) for arg in run)):
            raise ValueError(f"task {key}: run must be a non-empty list of strings")
        if task.get("temp", "runner") != "runner":
            raise ValueError(f"task {key}: temp can only be runner")
    for group, keys in groups.items():
        if not keys or len(set(keys)) != len(keys) or not set(keys) <= set(tasks):
            raise ValueError(f"group {group}: empty, repeated or unknown task")
    unused = set(tasks) - {key for keys in groups.values() for key in keys}
    if unused:
        raise ValueError(f"tasks in no group: {sorted(unused)}")
    return {group: [tasks[key] for key in keys] for group, keys in groups.items()}


def run_task(task, scratch):
    """Return (problem or None, seconds, output bytes) of one task."""
    temp = scratch / "t"
    temp.mkdir(parents=True)
    env = {**os.environ, **task.get("env", {}), **dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(temp))}
    argv = task["run"] if "run" in task else ["pwsh", "-NoProfile", "-NonInteractive", "-Command", PWSH % task["pwsh"]]
    log, started = scratch / "log", time.monotonic()
    try:
        # A file, not a pipe: a grandchild that outlives the task cannot hold the runner.
        with log.open("wb") as out:
            program = shutil.which(argv[0]) or argv[0]
            code = subprocess.run([program, *argv[1:]], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=subprocess.STDOUT).returncode
        problem = f"exit code {code}" if code else None
    except OSError as error:
        problem = f"could not start: {error}"
    seconds, output = time.monotonic() - started, log.read_bytes()
    if not problem and "unittest" in argv and not RAN.search(output):
        problem = "no tests ran"
    return problem, seconds, output


def write(data):
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def run_group(tasks, jobs=None):
    """Run every task, print each result as it ends and return the exit code."""
    jobs = min(len(tasks), jobs or os.cpu_count() or 4)
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    print(f"Running {len(tasks)} tasks, {jobs} at a time:", *(task["name"] for task in tasks), sep="\n  ", flush=True)
    started, results = time.monotonic(), {}
    with tempfile.TemporaryDirectory(prefix="arxp-", ignore_cleanup_errors=True) as ordinary, \
            tempfile.TemporaryDirectory(prefix="arxp-", dir=os.environ.get("RUNNER_TEMP") or None,
                                        ignore_cleanup_errors=True) as runner, \
            ThreadPoolExecutor(jobs) as pool:
        futures = {pool.submit(run_task, task, Path(runner if task.get("temp") else ordinary) / str(index)): index
                   for index, task in enumerate(tasks)}
        for future in as_completed(futures):
            index = futures[future]
            problem, seconds, output = results[index] = future.result()
            line = f"{'FAIL' if problem else 'PASS'} [{seconds:.1f}s] {tasks[index]['name']}"
            if problem:
                print(f"{line}: {problem}")
                write(output + b"\n")
            elif hosted:  # keep the whole log of a passing suite, folded
                print(f"::group::{line}")
                write(output + b"\n::endgroup::\n")
            else:
                print(line, flush=True)
    failed = [tasks[index]["name"] for index in sorted(results) if results[index][0]]
    print("\nSummary:")
    for index, (problem, seconds, _) in sorted(results.items()):
        print(f"{'FAIL' if problem else 'PASS'} [{seconds:.1f}s] {tasks[index]['name']}" + (f": {problem}" if problem else ""))
    print(f"{len(results) - len(failed)} of {len(tasks)} tasks passed in {time.monotonic() - started:.1f}s "
          f"({sum(seconds for _, seconds, _ in results.values()):.1f}s one after another)", flush=True)
    return 1 if failed or len(results) != len(tasks) else 0


def main(argv):
    groups = load(MANIFEST.read_text("utf-8"))
    parser = argparse.ArgumentParser(description="Run one group of parallel-steps.json")
    parser.add_argument("group", choices=sorted(groups))
    parser.add_argument("--jobs", type=int, help="tasks at a time (default: one per CPU)")
    args = parser.parse_args(argv)
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be at least 1")
    return run_group(groups[args.group], args.jobs)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
