"""Collect successful CI timings and product red intervals for main pushes."""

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


def runner_interruption(row):
    """Identify a zero-step runner cancellation without independent failures."""
    result = gh_json(
        f"runs/{row['id']}/attempts/{row['run_attempt']}/jobs?per_page=100",
        "{total_count,jobs:[.jobs[]|{name,conclusion,steps:[.steps[]|{name,conclusion}]}]}",
    )
    jobs = result["jobs"]
    if not jobs or len(jobs) != result["total_count"]:
        raise ValueError("Incomplete CI attempt job history")
    if not any(job["conclusion"] == "cancelled" and job["steps"] == [] for job in jobs):
        return False

    for job in jobs:
        failed = [step["name"] for step in job["steps"] if step["conclusion"] == "failure"]
        if job["conclusion"] == "failure" and (
            job["name"].startswith("verify (")
            and failed == ["Require every Rust and UI worker to succeed"]
        ):
            continue
        if failed or job["conclusion"] not in {"success", "skipped", "cancelled", "neutral"}:
            return False
    return True


def completed_history(run, as_of):
    rows = []
    for row in attempts(run):
        if row["status"] != "completed" or timestamp(row["updated_at"]) > as_of:
            continue
        row = dict(row)
        row["runner_interruption"] = (
            row["conclusion"] in {"failure", "cancelled"} and runner_interruption(row)
        )
        rows.append(row)
    return rows


def nearest_rank(values, percentile):
    ordered = sorted(values)
    return ordered[math.ceil(len(ordered) * percentile) - 1]


def parsed_timestamp(value):
    try:
        return timestamp(value)
    except (ValueError, TypeError, OverflowError):
        return None


def windows_rust_job_observation(run_id):
    """Return the Windows Rust job record, including zero-step starts/cancels."""
    jobs = gh_json(
        f"runs/{run_id}/attempts/1/jobs?per_page=100",
        '[.jobs[] | select(.name == "rust (windows-latest)") | {name,conclusion,runner_id,started_at,completed_at,steps:[.steps[]|{conclusion,started_at}]}]',
    )
    if len(jobs) != 1:
        return {"run_id": run_id, "missing": "Windows Rust job not unique"}
    return {"run_id": run_id, **jobs[0]}


def windows_rust_job_metrics(observations):
    """Summarize started jobs; only zero-step jobs without a start are excluded."""
    seconds = []
    cancellations = 0
    missing = []
    run_ids = []
    for row in observations:
        run_id = row["run_id"]
        if row.get("missing"):
            missing.append({"run_id": run_id, "reason": row["missing"]})
            continue
        steps = row.get("steps") or []
        parsed_steps = [parsed_timestamp(step.get("started_at")) for step in steps]
        started_step = any(value is not None for value in parsed_steps)
        job_start = parsed_timestamp(row.get("started_at"))
        runner_assigned = row.get("runner_id") is not None
        started = (runner_assigned and job_start is not None) or started_step
        if not started:
            if (runner_assigned and row.get("started_at")) or any(step.get("started_at") for step in steps):
                missing.append({"run_id": run_id, "reason": "invalid start timestamp; job excluded as not started"})
            continue
        job_end = parsed_timestamp(row.get("completed_at"))
        if job_start is None or job_end is None:
            missing.append({"run_id": run_id, "reason": "started job has no usable timestamps"})
            continue
        try:
            elapsed = (job_end - job_start).total_seconds()
            if elapsed < 0:
                raise ValueError("negative duration")
        except (ValueError, TypeError, OverflowError):
            missing.append({"run_id": run_id, "reason": "invalid job timestamps or duration"})
            continue
        seconds.append(elapsed)
        run_ids.append(run_id)
        cancellations += row["conclusion"] in {"cancelled", "timed_out"}
    details = {
        "sample_run_ids": run_ids,
        "excluded_never_started_count": sum(
            not row.get("missing")
            and not ((row.get("runner_id") is not None and parsed_timestamp(row.get("started_at")) is not None)
                     or any(parsed_timestamp(step.get("started_at")) is not None for step in (row.get("steps") or [])))
            for row in observations
        ),
        "missing_job_observations": missing,
    }
    if len(seconds) < SAMPLE_SIZE:
        return {}, {**details, "reason": "Insufficient started Windows Rust job timing samples"}
    return {
        "ci_windows_rust_job_p50_s": nearest_rank(seconds, 0.5),
        "ci_windows_rust_job_p90_s": nearest_rank(seconds, 0.9),
        "ci_windows_rust_job_cancels": cancellations,
    }, details


def collect_windows_rust_jobs(rows, as_of):
    candidates = sorted(
        (row for row in rows if row["status"] == "completed" and row["run_attempt"] == 1
         and timestamp(row["updated_at"]) <= as_of),
        key=lambda row: row["run_number"], reverse=True,
    )
    observations = []
    values, details = windows_rust_job_metrics([])
    for row in candidates:
        observation = windows_rust_job_observation(row["id"])
        observations.append(observation)
        values, details = windows_rust_job_metrics(observations)
        if values:
            break
    return values, details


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
        (item for item in completed if item[1][1] == 1 and item[2]["conclusion"] == "success"),
        key=lambda item: item[1], reverse=True,
    )[:SAMPLE_SIZE]
    if len(sample) < SAMPLE_SIZE:
        raise ValueError("Insufficient main push CI timing samples")

    # The highest completed run number governs main. An older run finishing
    # late or getting retried cannot overwrite the result for a newer push.
    latest = None
    red_since = None
    red_seconds = 0
    ignored = []
    for end, order, row, _ in sorted(completed, key=lambda item: item[:2]):
        if row.get("runner_interruption"):
            ignored.append([row["id"], row["run_attempt"]])
            continue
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
    }, [item[2]["id"] for item in sample], ignored


def collect_ci(revision, as_of):
    rows = []
    anchor = None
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
            for history in pool.map(lambda run: completed_history(run, as_of), candidates):
                rows.extend(history)
            # Older runs cannot supersede the latest completed pre-window
            # result. An infrastructure interruption cannot seed that state.
            seeded = any(not row["runner_interruption"] and timestamp(row["updated_at"]) <= start
                         for row in rows)
            successful_firsts = sum(row["run_attempt"] == 1 and row["conclusion"] == "success"
                                    for row in rows)
            if seeded and successful_firsts >= SAMPLE_SIZE:
                break
            if len(runs) < 100:
                break
    if anchor is None or not seeded:
        raise ValueError("CI history lacks the requested main revision or a completed pre-window run")
    if not any(row["id"] == anchor["id"] and row["status"] == "completed"
               and timestamp(row["updated_at"]) <= as_of for row in rows):
        raise ValueError("Requested main revision has no completed CI attempt as of the cutoff")
    values, run_ids, ignored = ci_metrics(rows, as_of)
    try:
        windows_values, windows_details = collect_windows_rust_jobs(rows, as_of)
    except Exception as error:
        windows_values = {}
        windows_details = {"reason": f"Windows Rust job metric collection failed ({type(error).__name__})"}
    values.update(windows_values)
    cutoff = {"as_of": as_of.isoformat()}
    details = {
        "ci_wall_p50_s": {**cutoff, "sample_run_ids": run_ids},
        "ci_wall_p90_s": {**cutoff, "sample_run_ids_from": "ci_wall_p50_s"},
        "ci_windows_rust_job_p50_s": {**cutoff, **windows_details},
        "ci_windows_rust_job_p90_s": {**cutoff, "sample_run_ids_from": "ci_windows_rust_job_p50_s"},
        "ci_windows_rust_job_cancels": {**cutoff, "sample_run_ids_from": "ci_windows_rust_job_p50_s"},
        "main_red_minutes_per_week": {
            **cutoff, "ignored_runner_interruptions": ignored,
        },
    }
    if "reason" in windows_details:
        for name in ("ci_windows_rust_job_p50_s", "ci_windows_rust_job_p90_s", "ci_windows_rust_job_cancels"):
            details[name] = {**cutoff, **windows_details}
    return values, details
