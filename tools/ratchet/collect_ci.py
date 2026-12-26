"""Collect successful CI timings and product red intervals for main pushes."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from http.client import HTTPException, HTTPResponse, HTTPSConnection, IncompleteRead
import json
import math
import os
import re
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


API = "repos/Dytschgo/arxcovo/actions"
RUNS = "workflows/ci.yml/runs?branch=main&event=push&per_page=100"
FIELDS = "{id,run_number,run_attempt,head_sha,status,conclusion,run_started_at,updated_at}"
SAMPLE_SIZE = 20
WINDOWS_SKIP_METRIC = "windows_ci_tests_skipped"
WINDOWS_SKIP_SAMPLE_SIZE = 5
WINDOWS_RUST_JOB = "rust (windows-latest)"
WINDOWS_RUST_SHARDS, WINDOWS_RUST_FOUR_SHARDS, WINDOWS_RUST_EIGHT_SHARDS = (
    tuple(f"rust (windows-latest, shard {index}/{count})" for index in range(1, count + 1)) for count in (2, 4, 8)
)
WINDOWS_RUST_BUILD = "rust (windows-latest, build)"
WINDOWS_RUST_CHECKS = "rust (windows-latest, checks)"
WINDOWS_RUST_ARCHIVED = (WINDOWS_RUST_BUILD, *WINDOWS_RUST_SHARDS, WINDOWS_RUST_CHECKS)
WINDOWS_RUST_FOUR_ARCHIVED = (WINDOWS_RUST_BUILD, *WINDOWS_RUST_FOUR_SHARDS, WINDOWS_RUST_CHECKS)
WINDOWS_RUST_EIGHT_ARCHIVED = (WINDOWS_RUST_BUILD, *WINDOWS_RUST_EIGHT_SHARDS, WINDOWS_RUST_CHECKS)
WINDOWS_RUST_SELECT = 'select(.name | startswith("rust (windows-latest"))'
MAX_JOB_LOG_BYTES = 4 * 1024 * 1024
JOB_LOG_READ_SIZE = 64 * 1024
JOB_LOG_SOCKET_TIMEOUT = 15
JOB_LOG_DEADLINE = 30
WINDOWS_SELF_TEST_END = {
    "Windows nextest partition and NTFS scratch helper regressions passed",
    "Windows nextest partition regressions passed",
}
LOG_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ")
ANSI_COLOR = re.compile(r"\x1b\[[0-9;]*m")
COUNT = r"([1-9][0-9]{0,8})"
WINDOWS_COVERAGE = re.compile(
    rf"Windows nextest coverage: {COUNT} scratch \+ {COUNT} NTFS = {COUNT} runnable tests, no overlaps"
)
WINDOWS_RUST_IGNORES = re.compile(
    r"Windows nextest Rust ignores: (0|[1-9][0-9]{0,8}) \(sha256 ([a-f0-9]{64})\)"
)
VOLUME_GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
WINDOWS_FILESYSTEM = re.compile(
    rf"Windows runner scratch filesystem: (ReFS|NTFS)(?: \(volume {VOLUME_GUID}\))?"
)
WINDOWS_SKIP = re.compile(
    rf"(?:##\[warning\]|::warning::)Intentionally skipping {COUNT} NTFS-dependent Windows tests "
    r"on ReFS runner scratch\. See https://github\.com/Dytschgo/arxcovo/issues/533"
)
NEXTEST_START = re.compile(rf"Starting {COUNT} tests? across [1-9][0-9]* binar(?:y|ies)(?: \([^()]*\))?")
NEXTEST_SUMMARY = re.compile(rf"Summary \[\s*[0-9]+\.[0-9]+s\] {COUNT} tests? run: .+")
WINDOWS_JOB_END = "Cleaning up orphan processes"


def gh_json(endpoint, projection):
    args = ["gh", "api", f"{API}/{endpoint}", "--jq", projection]
    try:
        result = subprocess.run(args, capture_output=True, timeout=60, check=False)
    except subprocess.TimeoutExpired:
        result = subprocess.run(args, capture_output=True, timeout=60, check=False)
    if result.returncode:
        raise ValueError("GitHub Actions API request failed")
    return json.loads(result.stdout)


class JobLogFetchError(ValueError):
    """A log fetch failure with no credentials, signed URL, or response body."""

    def __init__(self, operation, status=None):
        self.operation = operation
        self.status = status
        super().__init__(operation if status is None else f"{operation} (HTTP {status})")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JobLogHeaderReader:
    """Check physical lines before the email parser can normalize or discard them."""

    def __init__(self, stream):
        self.stream = stream
        self.expect_status = True

    def close(self):
        self.stream.close()

    def readline(self, limit):
        line = self.stream.readline(limit)
        if self.expect_status:
            self.expect_status = False
        elif line in (b"\r\n", b"\n"):
            # http.client reads another status after an informational 100.
            self.expect_status = True
        else:
            name, colon, _ = line.partition(b":")
            if (not colon or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                    or b"\r" in line.removesuffix(b"\n").removesuffix(b"\r")):
                raise HTTPException("Invalid job log response headers")
        return line


class JobLogHTTPResponse(HTTPResponse):
    def begin(self):
        stream = self.fp
        self.fp = JobLogHeaderReader(stream)
        try:
            super().begin()
        finally:
            if self.fp is not None:  # A bad status line can close the response.
                self.fp = stream


class JobLogHTTPSConnection(HTTPSConnection):
    response_class = JobLogHTTPResponse


class JobLogHTTPSHandler(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(JobLogHTTPSConnection, request, context=self._context)


def job_log_token():
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        return token
    try:
        token = subprocess.check_output(
            ["gh", "auth", "token", "--hostname", "github.com"],
            stderr=subprocess.DEVNULL, timeout=10,
        ).decode("ascii").strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise JobLogFetchError("Resolve Windows Rust job log credentials") from None
    if not token:
        raise JobLogFetchError("Resolve Windows Rust job log credentials")
    return token


def open_job_log_response(opener, request, operation):
    try:
        return opener.open(request, timeout=JOB_LOG_SOCKET_TIMEOUT)
    except HTTPError as error:
        return error
    except URLError as error:
        if isinstance(error.reason, TimeoutError):
            raise JobLogFetchError(f"{operation} timed out") from None
        raise JobLogFetchError(operation) from None
    except TimeoutError:
        raise JobLogFetchError(f"{operation} timed out") from None
    except (OSError, HTTPException, ValueError):
        raise JobLogFetchError(operation) from None


def signed_job_log_url(location):
    if not location:
        raise JobLogFetchError("Windows Rust job log redirect missing Location header", 302)
    try:
        url = urlsplit(location)
        if (url.scheme == "https" and (url.hostname or "").endswith(".blob.core.windows.net")
                and url.username is None and url.password is None
                and url.port in (None, 443) and not url.fragment):
            return location
    except ValueError:
        pass
    raise JobLogFetchError("Validate Windows Rust job log redirect", 302)


def read_job_log_body(response):
    # The Azure Get Blob response has a fixed length. Reject other framing
    # before http.client has a chance to decode the body.
    if response.headers.get_all("Transfer-Encoding"):
        raise JobLogFetchError("Unexpected Transfer-Encoding for Windows Rust job log", response.status)
    lengths = response.headers.get_all("Content-Length", ())
    if len(lengths) != 1:
        raise JobLogFetchError("Expected exactly one Windows Rust job log Content-Length", response.status)
    length = response.length
    if length is None or not re.fullmatch(r"[0-9]+", lengths[0].strip(" \t")):
        raise JobLogFetchError("Invalid Windows Rust job log Content-Length", response.status)
    if length > MAX_JOB_LOG_BYTES:
        raise JobLogFetchError("Windows Rust job log exceeds the read limit", response.status)

    data = bytearray()
    try:
        while len(data) < length:
            size = min(length - len(data), JOB_LOG_READ_SIZE)
            chunk = response.read(size)
            if len(chunk) != size:
                raise JobLogFetchError("Incomplete Windows Rust job log body", response.status)
            data.extend(chunk)
    except IncompleteRead:
        raise JobLogFetchError("Incomplete Windows Rust job log body", response.status) from None
    except TimeoutError:
        raise JobLogFetchError("Read Windows Rust job log timed out", response.status) from None
    except (OSError, HTTPException):
        raise JobLogFetchError("Read Windows Rust job log", response.status) from None
    return bytes(data)


def fetch_job_log(job_id):
    opener = build_opener(NoRedirect(), JobLogHTTPSHandler())
    request = Request(f"https://api.github.com/{API}/jobs/{job_id}/logs", headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    request.add_unredirected_header("Authorization", f"Bearer {job_log_token()}")
    request_url = "Request Windows Rust job log URL"
    with open_job_log_response(opener, request, request_url) as api:
        if api.status != 302 or api.headers.defects:
            raise JobLogFetchError(request_url, api.status)
        location = signed_job_log_url(api.headers.get("Location"))
    # The signed storage URL authenticates the download on its own.
    download = "Download Windows Rust job log"
    with open_job_log_response(opener, Request(location), download) as response:
        if response.status != 200 or response.headers.defects:
            raise JobLogFetchError(download, response.status)
        return read_job_log_body(response)


def write_job_log(job_id):
    try:
        data = fetch_job_log(job_id)
    except JobLogFetchError as error:
        print(json.dumps([error.operation, error.status]), file=sys.stderr)
        return 1
    sys.stdout.buffer.write(data)
    return 0


def gh_job_log(job_id):
    if type(job_id) is not int or job_id <= 0:
        raise ValueError("Invalid Windows Rust job ID")
    # Socket timeouts measure inactivity. A worker process bounds the whole
    # transaction even if headers or the body keep arriving in small pieces.
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", __file__, "--fetch-job-log", str(job_id)],
            capture_output=True, timeout=JOB_LOG_DEADLINE, check=False,
        )
    except subprocess.TimeoutExpired:
        raise JobLogFetchError("Fetch Windows Rust job log timed out") from None
    except OSError:
        raise JobLogFetchError("Start Windows Rust job log fetch") from None
    if result.returncode:
        try:
            operation, status = json.loads(result.stderr)
        except (TypeError, ValueError):
            raise JobLogFetchError("Fetch Windows Rust job log") from None
        raise JobLogFetchError(operation, status)
    return result.stdout.decode("utf-8", errors="replace")


def windows_skip_report(log):
    """Read production skips, filesystem and the advisory Rust ignore inventory."""
    real = False
    after_workspace = job_ended = False
    coverage = filesystem = skipped = None
    ignored_inventory = None
    saw_ignored_inventory = False
    partition = None
    completed = []
    for raw in log.splitlines(keepends=True):
        line = ANSI_COLOR.sub("", LOG_TIMESTAMP.sub("", raw)).strip()
        if not real:
            real = line in WINDOWS_SELF_TEST_END
            continue
        if line == WINDOWS_JOB_END and raw.endswith("\n"):
            job_ended = True
            break
        if line.startswith("##[group]Run "):
            after_workspace = True
        if after_workspace:
            continue
        if line.startswith("Windows nextest coverage:"):
            match = WINDOWS_COVERAGE.fullmatch(line)
            if coverage is not None or not match:
                raise ValueError("Invalid Windows nextest coverage")
            coverage = tuple(map(int, match.groups()))
            if sum(coverage[:2]) != coverage[2]:
                raise ValueError("Invalid Windows nextest coverage total")
        elif line.startswith("Windows nextest Rust ignores:"):
            match = WINDOWS_RUST_IGNORES.fullmatch(line)
            if match and coverage is not None and filesystem is None and not saw_ignored_inventory:
                ignored_inventory = int(match[1]), match[2]
            else:
                ignored_inventory = None
            saw_ignored_inventory = True
        elif line.startswith("Windows runner scratch filesystem:"):
            # The VHDX helper self-test can print probe output after the
            # partition self-test and before the real coverage line.
            if coverage is None:
                continue
            match = WINDOWS_FILESYSTEM.fullmatch(line)
            if filesystem is not None or not match:
                raise ValueError("Invalid Windows scratch filesystem report")
            filesystem = match[1]
        elif line.startswith(("##[warning]Intentionally skipping", "::warning::Intentionally skipping")):
            match = WINDOWS_SKIP.fullmatch(line)
            if filesystem != "ReFS" or skipped is not None or partition is not None or completed or not match:
                raise ValueError("Invalid Windows nextest skip warning")
            skipped = int(match[1])
        elif match := NEXTEST_START.fullmatch(line):
            if filesystem is None or partition is not None:
                raise ValueError("Unexpected Windows nextest partition start")
            partition = int(match[1])
        elif match := NEXTEST_SUMMARY.fullmatch(line):
            if partition != int(match[1]):
                raise ValueError("Windows nextest summary does not match its partition")
            completed.append(partition)
            partition = None
    if coverage is None:
        return None
    if filesystem is None:
        raise ValueError("Missing production Windows scratch filesystem")
    if not job_ended:
        raise ValueError("Missing Windows Rust job teardown marker")
    scratch, ntfs, _ = coverage
    if skipped is not None:
        if skipped != ntfs or completed != [scratch] or partition is not None:
            raise ValueError("Windows nextest skip warning disagrees with the inventory or runs")
        return skipped, filesystem, ignored_inventory
    if completed != [scratch, ntfs] or partition is not None:
        raise ValueError("Missing completion summaries for both Windows nextest partitions")
    return 0, filesystem, ignored_inventory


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


def windows_job_names(jobs):
    names = {job["name"] for job in jobs}
    for layout in ((WINDOWS_RUST_JOB,), WINDOWS_RUST_SHARDS, WINDOWS_RUST_ARCHIVED, WINDOWS_RUST_FOUR_ARCHIVED,
                   WINDOWS_RUST_EIGHT_ARCHIVED):
        if names == set(layout):
            return layout
    raise ValueError("Incomplete or mixed Windows Rust job layout")


def windows_rust_job_observation(run_id):
    """Return one observation per run, including zero-step starts/cancels."""
    jobs = gh_json(
        f"runs/{run_id}/attempts/1/jobs?per_page=100",
        f'[.jobs[] | {WINDOWS_RUST_SELECT} | '
        '{name,conclusion,runner_id,started_at,completed_at,steps:[.steps[]|{conclusion,started_at}]}]',
    )
    try:
        names = windows_job_names(jobs)
        if len(jobs) != len(names):
            raise ValueError("Windows Rust job not unique")
    except ValueError as error:
        return {"run_id": run_id, "missing": str(error)}
    return {"run_id": run_id, "jobs": jobs}


def runner_assigned(row):
    """A runner id of zero or null means the job never acquired a runner."""
    return row.get("runner_id") not in (None, 0)


def windows_job_started(row):
    steps = row.get("steps") or []
    started_step = any(parsed_timestamp(step.get("started_at")) is not None for step in steps)
    job_start = parsed_timestamp(row.get("started_at"))
    return (runner_assigned(row) and job_start is not None) or started_step


def windows_skip_observation(run_id, attempt):
    if any(type(value) is not int or value <= 0 for value in (run_id, attempt)):
        raise ValueError("Invalid CI run ID or attempt")
    jobs = gh_json(
        f"runs/{run_id}/jobs?filter=all&per_page=100",
        '{total_count,listed:(.jobs|length),attempts:([.jobs[].run_attempt]|unique),'
        f'windows:[.jobs[] | {WINDOWS_RUST_SELECT} '
        '| {id,name,status,run_attempt,runner_id,started_at,steps:[.steps[]|{started_at}]}]}',
    )
    if jobs["total_count"] != jobs["listed"]:
        raise ValueError("Incomplete Windows Rust job history")
    if attempt not in jobs["attempts"]:
        raise ValueError("Requested CI attempt does not exist in the job history")
    # A failed-jobs-only rerun can reuse any Windows shard independently.
    eligible = [job for job in jobs["windows"] if 0 < job["run_attempt"] <= attempt]
    reports = []
    ignored_inventories = set()
    for name in windows_job_names(eligible):
        if name in (WINDOWS_RUST_BUILD, WINDOWS_RUST_CHECKS):
            continue
        named = [job for job in eligible if job["name"] == name]
        latest = max(job["run_attempt"] for job in named)
        matches = [job for job in named if job["run_attempt"] == latest]
        if len(matches) != 1 or matches[0]["status"] != "completed":
            raise ValueError("No unique completed Windows Rust job for this attempt")
        job = matches[0]
        report = windows_skip_report(gh_job_log(job["id"])) if windows_job_started(job) else None
        skipped, filesystem, ignored_inventory = report or (None, None, None)
        reports.append({"job_id": job["id"], "job_attempt": latest, "skipped": skipped, "filesystem": filesystem})
        ignored_inventories.add(ignored_inventory)
    # Unlike partition skips, each ignore inventory covers the full build.
    rust_ignored = None
    if len(ignored_inventories) == 1 and None not in ignored_inventories:
        (rust_ignored, _), = ignored_inventories
    if len(reports) == 1:
        return {**reports[0], "rust_ignored": rust_ignored}
    observation = {"shards": reports, "rust_ignored": rust_ignored}
    if any(report["skipped"] is None for report in reports):
        return {**observation, "skipped": None, "filesystem": None}
    filesystem = "ReFS" if any(report["filesystem"] == "ReFS" for report in reports) else "NTFS"
    return {**observation, "skipped": sum(report["skipped"] for report in reports), "filesystem": filesystem}


def collect_windows_skips(rows):
    # Compare at most one observation per push, taking its latest completed attempt.
    candidates = {}
    for row in sorted(rows, key=lambda row: (row["run_number"], row["run_attempt"]), reverse=True):
        candidates.setdefault(row["id"], row)
        if len(candidates) == WINDOWS_SKIP_SAMPLE_SIZE:
            break
    details = {"samples": []}
    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = [pool.submit(windows_skip_observation, row["id"], row["run_attempt"])
                   for row in candidates.values()]
        for row, observation in zip(candidates.values(), pending):
            sample = {"run_id": row["id"], "attempt": row["run_attempt"]}
            try:
                sample.update(observation.result())
            except (KeyError, OSError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
                sample["reason"] = (
                    str(error) if type(error) in (ValueError, JobLogFetchError) else type(error).__name__
                )
            details["samples"].append(sample)
    if any("reason" in sample for sample in details["samples"]):
        return None, {**details, "reason": "Could not measure every sampled Windows Rust job log"}
    refs_counts = [sample["skipped"] for sample in details["samples"] if sample["filesystem"] == "ReFS"]
    if not refs_counts:
        return None, {**details, "reason": "No production Windows nextest report from a ReFS runner in the sample"}
    return max(refs_counts), details


def windows_rust_job_metrics(observations):
    """Measure one Windows critical path per run with a complete layout."""
    seconds = []
    cancellations = 0
    never_started = 0
    missing = []
    run_ids = []
    for row in observations:
        run_id = row["run_id"]
        if row.get("missing"):
            missing.append({"run_id": run_id, "reason": row["missing"]})
            continue
        jobs = row["jobs"]
        spans = {}
        any_never_started = False
        for job in jobs:
            steps = job.get("steps") or []
            if not windows_job_started(job):
                any_never_started = True
                if (runner_assigned(job) and job.get("started_at")) or any(step.get("started_at") for step in steps):
                    missing.append({"run_id": run_id, "reason": "invalid start timestamp; job excluded as not started"})
                continue
            job_start = parsed_timestamp(job.get("started_at"))
            job_end = parsed_timestamp(job.get("completed_at"))
            if job_start is None or job_end is None:
                missing.append({"run_id": run_id, "reason": "started job has no usable timestamps"})
                continue
            elapsed = (job_end - job_start).total_seconds()
            if elapsed < 0:
                missing.append({"run_id": run_id, "reason": "invalid job timestamps or duration"})
                continue
            spans[job.get("name")] = (job_start, job_end)
        never_started += any_never_started
        if len(spans) != len(jobs):
            continue
        critical = max((end - start).total_seconds() for start, end in spans.values())
        if WINDOWS_RUST_BUILD in spans:
            build_start, build_end = spans[WINDOWS_RUST_BUILD]
            shards = [span for name, span in spans.items() if name not in (WINDOWS_RUST_BUILD, WINDOWS_RUST_CHECKS)]
            if any(start < build_end for start, _ in shards):
                missing.append({"run_id": run_id, "reason": "Windows shard started before the archive build completed"})
                continue
            critical = max(critical, *((end - build_start).total_seconds() for _, end in shards))
        seconds.append(critical)
        run_ids.append(run_id)
        cancellations += sum(job["conclusion"] in {"cancelled", "timed_out"} for job in jobs)
    details = {
        "sample_run_ids": run_ids,
        "excluded_never_started_count": never_started,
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
    skipped, skip_details = collect_windows_skips(rows)
    if skipped is not None:
        values[WINDOWS_SKIP_METRIC] = skipped
    cutoff = {"as_of": as_of.isoformat()}
    details = {
        "ci_wall_p50_s": {**cutoff, "sample_run_ids": run_ids},
        "ci_wall_p90_s": {**cutoff, "sample_run_ids_from": "ci_wall_p50_s"},
        "ci_windows_rust_job_p50_s": {**cutoff, **windows_details},
        "ci_windows_rust_job_p90_s": {**cutoff, "sample_run_ids_from": "ci_windows_rust_job_p50_s"},
        "ci_windows_rust_job_cancels": {**cutoff, "sample_run_ids_from": "ci_windows_rust_job_p50_s"},
        WINDOWS_SKIP_METRIC: {**cutoff, **skip_details},
        "main_red_minutes_per_week": {
            **cutoff, "ignored_runner_interruptions": ignored,
        },
    }
    if "reason" in windows_details:
        for name in ("ci_windows_rust_job_p50_s", "ci_windows_rust_job_p90_s", "ci_windows_rust_job_cancels"):
            details[name] = {**cutoff, **windows_details}
    return values, details


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--fetch-job-log":
        sys.exit("Expected --fetch-job-log JOB_ID")
    sys.exit(write_job_log(int(sys.argv[2])))
