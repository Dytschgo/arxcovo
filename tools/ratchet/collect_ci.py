"""Collect timing and red intervals for the main push CI workflow."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import json
import math
import subprocess


API = "repos/Dytschgo/arxcovo/actions"
RUNS = "workflows/ci.yml/runs?branch=main&event=push&per_page=100"
FIELDS = "{id,run_number,run_attempt,head_sha,status,conclusion,run_started_at,updated_at}"
SAMPLE_SIZE = 20


def gh_json(endpoint, projection):
    args = ["gh", "api", f"{API}/{endpoint}", "--jq", projection]
    try:
        result = subprocess.run(args, capture_output=True, timeout=60, check=False)
    except subprocess.TimeoutExpired:
        result = subprocess.run(args, capture_output=True, timeout=60, check=False)
    if result.returncode:
        raise ValueError("GitHub Actions API request failed")
    return json.loads(result.stdout)


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("CI timestamp must include a timezone")
    return parsed


def attempts(run):
    rows = []
    for number in range(1, run["run_attempt"]):
        prior = gh_json(f"runs/{run['id']}/attempts/{number}", FIELDS)
        if any(prior[key] != run[key] for key in ("id", "run_number", "head_sha")):
            raise ValueError("CI attempt does not match its workflow run")
        if prior["run_attempt"] != number or prior["status"] != "completed":
            raise ValueError("Invalid prior CI attempt")
        rows.append(prior)
    return [*rows, run]


def nearest_rank(values, percentile):
    ordered = sorted(values)
    return ordered[math.ceil(len(ordered) * percentile) - 1]


def ci_metrics(rows, as_of):
    start = as_of - timedelta(days=7)
    completed = []
    for row in rows:
        if row["status"] != "completed":
            continue
        end = timestamp(row["updated_at"])
        if end > as_of:
            continue
        elapsed = (end - timestamp(row["run_started_at"])).total_seconds()
        if elapsed < 0 or not row["conclusion"]:
            raise ValueError("Invalid completed CI attempt")
        order = (row["run_number"], row["run_attempt"])
        completed.append((end, order, row, elapsed))

    sample = sorted(
        (item for item in completed if item[1][1] == 1),
        key=lambda item: item[1], reverse=True,
    )[:SAMPLE_SIZE]
    if len(sample) < SAMPLE_SIZE:
        raise ValueError("Insufficient main push CI timing samples")

    # The highest completed run number governs main. An older run finishing
    # late or getting retried cannot overwrite the result for a newer push.
    latest = None
    red_since = None
    red_seconds = 0
    for end, order, row, _ in sorted(completed, key=lambda item: item[:2]):
        if latest is not None and order <= latest:
            continue
        latest = order
        if row["conclusion"] != "success":
            if red_since is None:
                red_since = max(start, end)
        elif red_since is not None:
            red_seconds += max(0, (end - red_since).total_seconds())
            red_since = None
    if red_since is not None:
        red_seconds += (as_of - red_since).total_seconds()

    seconds = [item[3] for item in sample]
    return {
        "ci_wall_p50_s": nearest_rank(seconds, 0.5),
        "ci_wall_p90_s": nearest_rank(seconds, 0.9),
        "main_red_minutes_per_week": round(red_seconds / 60, 2),
    }, [item[2]["id"] for item in sample]


def collect_ci(revision, as_of):
    rows = []
    anchor = None
    seeded = False
    first_attempts = 0
    start = as_of - timedelta(days=7)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for page in range(1, 11):
            runs = gh_json(f"{RUNS}&page={page}", f"[.workflow_runs[] | {FIELDS}]")
            candidates = []
            for run in runs:
                if anchor is None:
                    if run["head_sha"] != revision:
                        continue
                    anchor = run
                candidates.append(run)
                # A completed latest attempt predating the window gives us an
                # initial state. Older run numbers cannot change it thereafter.
                if (run["status"] == "completed" and timestamp(run["updated_at"]) <= start
                        and first_attempts + len(candidates) >= SAMPLE_SIZE):
                    break
            for history in pool.map(attempts, candidates):
                rows.extend(history)
                oldest = history[0]
                if oldest["status"] == "completed" and timestamp(oldest["updated_at"]) <= as_of:
                    first_attempts += 1
                seeded |= (
                    history[-1]["status"] == "completed"
                    and timestamp(history[-1]["updated_at"]) <= start
                )
            if seeded and first_attempts >= SAMPLE_SIZE:
                break
            if len(runs) < 100:
                break
    if anchor is None or not seeded:
        raise ValueError("CI history lacks the requested main revision or a completed pre-window run")
    if not any(row["id"] == anchor["id"] and row["status"] == "completed"
               and timestamp(row["updated_at"]) <= as_of for row in rows):
        raise ValueError("Requested main revision has no completed CI attempt as of the cutoff")
    values, run_ids = ci_metrics(rows, as_of)
    return values, {"as_of": as_of.isoformat(), "sample_run_ids": run_ids}
