import io
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from email.errors import MessageDefect
from email.message import Message
from hashlib import sha256
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from collect_ci import (
    JobLogFetchError, MAX_JOB_LOG_BYTES, WINDOWS_RUST_EIGHT_ARCHIVED, WINDOWS_RUST_FOUR_ARCHIVED, WINDOWS_RUST_JOB,
    WINDOWS_RUST_SHARDS, WINDOWS_SKIP_METRIC,
    collect_windows_skips, fetch_job_log, gh_job_log,
    windows_skip_observation, windows_skip_report,
)
from ratchet import ROOT, check_windows_skips, load_snapshot


SELF_TEST = """2026-12-02T02:16:49.9614221Z Windows nextest coverage: 1 scratch + 2 NTFS = 3 runnable tests, no overlaps
2026-12-02T02:16:49.9615853Z Windows runner scratch filesystem: exFAT
2026-12-02T02:16:50.0512256Z Windows nextest partition and NTFS scratch helper regressions passed
"""
COVERAGE = "2026-12-02T02:19:14.8955503Z Windows nextest coverage: 2231 scratch + 232 NTFS = 2463 runnable tests, no overlaps\n"
REFS = "2026-12-02T02:19:14.9106812Z Windows runner scratch filesystem: ReFS\n"
NTFS = REFS.replace("ReFS", "NTFS")
WARNING = (
    "2026-12-02T02:19:14.9128484Z ##[warning]Intentionally skipping 232 NTFS-dependent Windows tests "
    "on ReFS runner scratch. See https://github.com/Dytschgo/arxcovo/issues/533\n"
)
SCRATCH_START = (
    "2026-12-02T02:19:15.1653553Z \x1b[32;1m    Starting\x1b[0m \x1b[1m2231\x1b[0m tests across "
    "\x1b[1m29\x1b[0m binaries (284 tests skipped)\n"
)
NTFS_START = "2026-12-02T02:23:49.1328290Z     Starting 232 tests across 1 binary (1835 tests and 28 binaries skipped)\n"
SCRATCH_SUMMARY = "2026-12-02T02:21:51.4188353Z Summary [ 156.253s] 2231 tests run: 2231 passed, 284 skipped\n"
NTFS_SUMMARY = "2026-12-02T02:28:44.1328290Z Summary [ 275.612s] 232 tests run: 232 passed (3 slow), 1835 skipped\n"
NEXT_STEP = "2026-12-02T02:28:49.1328290Z ##[group]Run python -I -B scripts/check-bound-sqlite.py\n"
JOB_END = "2026-12-02T02:29:49.1328290Z Cleaning up orphan processes\n"
SCRATCH_PARTITION = SCRATCH_START + SCRATCH_SUMMARY
BOTH_PARTITIONS = SCRATCH_PARTITION + NTFS_START + NTFS_SUMMARY
REFS_LOG = SELF_TEST + COVERAGE + REFS + WARNING + SCRATCH_PARTITION + JOB_END
NTFS_LOG = SELF_TEST + COVERAGE + NTFS + BOTH_PARTITIONS + JOB_END
VHDX_SELF_TEST = """2026-12-02T03:01:49.9614221Z Windows nextest coverage: 1 scratch + 2 NTFS = 3 runnable tests, no overlaps
2026-12-02T03:01:50.0512256Z Windows nextest partition regressions passed
2026-12-02T03:01:50.9128484Z Windows runner scratch filesystem: exFAT (volume 60183151-967b-42a3-b34c-ad8c38d1d8ef)
2026-12-02T03:01:50.9128484Z Windows runner scratch filesystem: ReFS (volume 60183151-967b-42a3-b34c-ad8c38d1d8ef)
2026-12-02T03:01:51.1328290Z Windows NTFS VHDX setup, probe and cleanup regressions passed
"""
VHDX_REFS = "Windows runner scratch filesystem: ReFS (volume 205c101e-5d1e-43bb-9056-8b2667e5ffc1)\n"
VHDX_SETUP = """Windows NTFS VHDX probe: E:\\ filesystem NTFS (volume cbc66956-fa46-447f-a509-0cbb535fc19d)
Windows NTFS VHDX setup elapsed: 1942 ms
"""
RUST_IGNORES = f"Windows nextest Rust ignores: 3 (sha256 {'a' * 64})\n"
VHDX_REFS_LOG = VHDX_SELF_TEST + COVERAGE + VHDX_REFS + VHDX_SETUP + BOTH_PARTITIONS + JOB_END
VHDX_NTFS_LOG = VHDX_SELF_TEST + COVERAGE + VHDX_REFS.replace("ReFS", "NTFS") + BOTH_PARTITIONS + JOB_END
# run-windows-nextest.ps1 prints every shard's split, then this shard's coverage and the
# ignore inventory, before the VHDX helper reports the volume-qualified scratch filesystem.
SHARD_COVERAGE = (
    "2026-12-02T03:04:14.8901234Z Windows nextest shard coverage: 1/4 (2231 scratch, 232 NTFS) + "
    "2/4 (700 scratch, 70 NTFS) + 3/4 (800 scratch, 80 NTFS) + 4/4 (732 scratch, 81 NTFS) = 4926 runnable tests, no overlaps\n"
)
VHDX_REFS_SKIP_LOG = (
    VHDX_SELF_TEST + SHARD_COVERAGE + COVERAGE + RUST_IGNORES + VHDX_REFS + WARNING + SCRATCH_PARTITION + JOB_END
)
EMPTY_SHA256 = sha256(b"").hexdigest()
RUN_WINDOWS_NEXTEST = ROOT / "tools/ci/run-windows-nextest.ps1"
# Stub cargo for run-windows-nextest.ps1: 16 disjoint one-test slices, an unfiltered
# listing carrying the requested ignored identities, and a failing scratch run that
# stops the emitter before any evidence binding.
EMITTER_DRIVER = r"""
param([string]$Runner, [string]$Root)
$ErrorActionPreference = 'Stop'
# PowerShell names are case-insensitive and dynamically scoped: keep this distinct from
# the runner's -IgnoredTests parameter, which cargo would otherwise see instead.
$stubRustIgnores = @($env:ARX_TEST_RUST_IGNORES | ConvertFrom-Json)
function cargo {
    if ($args[1] -eq 'run') {
        Set-Variable -Name LASTEXITCODE -Value 7 -Scope 1
        return
    }
    $filter = $args.IndexOf('-E')
    $partition = $args.IndexOf('--partition')
    $slice = if ($filter -lt 0) { 'all' } else {
        $volume = if ($args[$filter + 1].StartsWith('not (')) { 'scratch' } else { 'ntfs' }
        "$($args[$partition + 1])|$volume"
    }
    $slices = foreach ($index in 1..8) { "hash:$index/8|scratch", "hash:$index/8|ntfs" }
    if ($slice -ne 'all' -and $slice -notin $slices) { throw "Unexpected slice $slice" }
    $names = if ($slice -eq 'all') { $slices } else { $slice }
    $suites = @{}
    foreach ($name in $names) {
        $suites['arxd'] = $suites['arxd'] ?? @{ status = 'listed'; testcases = @{} }
        $suites['arxd'].testcases[$name] = @{ ignored = $false; 'filter-match' = @{ status = 'matches' } }
    }
    if ($slice -eq 'all') {
        foreach ($pair in $stubRustIgnores) {
            $suites[$pair[0]] = $suites[$pair[0]] ?? @{ status = 'listed'; testcases = @{} }
            $suites[$pair[0]].testcases[$pair[1]] = @{
                ignored = $true; 'filter-match' = @{ status = 'mismatch'; reason = 'ignored' }
            }
        }
    }
    @{ 'rust-suites' = $suites } | ConvertTo-Json -Depth 8
    Set-Variable -Name LASTEXITCODE -Value 0 -Scope 1
}
Push-Location -LiteralPath $Root
try {
    & $Runner -Shard 1 -GetNtfsTestTemp { $Root }
} finally {
    Pop-Location
}
exit $LASTEXITCODE
"""


def run_windows_nextest_emitter(ignored):
    """Run the real emitter with stub cargo and return its Rust ignore inventory lines."""
    with tempfile.TemporaryDirectory() as scratch:
        driver = Path(scratch) / "drive-emitter.ps1"
        driver.write_text(EMITTER_DRIVER, encoding="utf-8")
        environment = os.environ | {
            "RUNNER_TEMP": scratch, "WINDOWS_BUILD_DIGEST": "b" * 64,
            "ARX_TEST_RUST_IGNORES": json.dumps([list(pair) for pair in ignored]),
        }
        result = subprocess.run(
            [shutil.which("pwsh"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(driver), str(RUN_WINDOWS_NEXTEST), scratch],
            capture_output=True, text=True, encoding="utf-8", env=environment, timeout=120, check=False,
        )
    # Exit 7 is the stubbed scratch run, so the emitter passed its coverage guard first.
    if result.returncode != 7:
        raise AssertionError(f"emitter exited {result.returncode}: {result.stdout}{result.stderr}")
    return [line for line in result.stdout.splitlines() if line.startswith("Windows nextest Rust ignores:")]
JOB_LOG_URL = "https://api.github.com/repos/Dytschgo/arxcovo/actions/jobs/81/logs"
STORAGE_URL = "https://productionresultssa4.blob.core.windows.net/log?sig=fixture-signature"
REDIRECT_HEAD = b"HTTP/1.1 302 Found\r\nLocation: " + STORAGE_URL.encode() + b"\r\n"
STORAGE_HEAD = b"HTTP/1.1 200 OK\r\n"
JOB_LOG_FRAMING = (
    ("chunked", b"Transfer-Encoding: chunked\r\n", b"0\r\n\r\n",
     "Unexpected Transfer-Encoding for Windows Rust job log"),
    ("conflicting length", b"Content-Length: 1\r\nContent-Length: 2\r\n", b"x",
     "Expected exactly one Windows Rust job log Content-Length"),
    ("invalid length", b"Content-Length: -1\r\n", b"",
     "Invalid Windows Rust job log Content-Length"),
    ("oversized length", f"Content-Length: {MAX_JOB_LOG_BYTES + 1}\r\n".encode(), b"",
     "Windows Rust job log exceeds the read limit"),
    ("truncated body", b"Content-Length: 100\r\n", b"short",
     "Incomplete Windows Rust job log body"),
)
WIRE_LOG = b"ok"
WIRE_LOG_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def signed_redirect(location=STORAGE_URL):
    headers = Message()
    headers["Location"] = location
    return HTTPError(JOB_LOG_URL, 302, "Found", headers, io.BytesIO())


def wire_response(headers, body):
    class FixtureSocket:
        def makefile(self, mode):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n" + body)

    response = HTTPResponse(FixtureSocket())
    response.begin()
    return response


def log_response(body):
    return wire_response(f"Content-Length: {len(body)}\r\n".encode(), body)


def stage_job_log_wire(stack, replies, stub_read=True):
    """Serve scripted hop replies on socket pairs. Returns remaining sockets and the read mock."""
    sockets = []
    for reply in replies:
        client, server = socket.socketpair()
        sockets.append(stack.enter_context(client))
        stack.enter_context(server)
        server.sendall(reply)
        server.shutdown(socket.SHUT_WR)

    def connect(connection):
        connection.sock = sockets.pop(0)

    stack.enter_context(patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "no_proxy": "*"}))
    stack.enter_context(patch("http.client.HTTPSConnection.connect", connect))
    read = stack.enter_context(patch.object(HTTPResponse, "read")) if stub_read else None
    return sockets, read


class WindowsSkipTests(unittest.TestCase):
    def test_refs_log_reads_only_production_skip_warning(self):
        mocked = WARNING.replace("skipping 232", "skipping 2")
        for prefix in ("##[warning]", "::warning::"):
            log = mocked + REFS_LOG.replace("##[warning]", prefix)
            log = log.removesuffix(JOB_END) + NEXT_STEP + WARNING + JOB_END
            self.assertEqual(windows_skip_report(log), (232, "ReFS", None))

    def test_both_partitions_prove_zero_even_on_refs(self):
        self.assertEqual(windows_skip_report(NTFS_LOG), (0, "NTFS", None))
        self.assertEqual(windows_skip_report(VHDX_NTFS_LOG), (0, "NTFS", None))
        self.assertEqual(windows_skip_report(VHDX_REFS_LOG), (0, "ReFS", None))

    def test_current_vhdx_refs_log_keeps_skip_warning_and_ignore_inventory(self):
        self.assertEqual(windows_skip_report(VHDX_REFS_SKIP_LOG), (232, "ReFS", (3, "a" * 64)))
        self.assertEqual(windows_skip_report(VHDX_REFS_SKIP_LOG.replace(RUST_IGNORES, "")), (232, "ReFS", None))
        empty = VHDX_REFS_SKIP_LOG.replace(RUST_IGNORES, f"Windows nextest Rust ignores: 0 (sha256 {EMPTY_SHA256})\n")
        self.assertEqual(windows_skip_report(empty), (232, "ReFS", (0, EMPTY_SHA256)))
        for case, log in (
            ("count disagrees with coverage", VHDX_REFS_SKIP_LOG.replace("skipping 232", "skipping 231")),
            ("duplicate warning", VHDX_REFS_SKIP_LOG.replace(WARNING, WARNING * 2)),
            ("warning before filesystem", VHDX_REFS_SKIP_LOG.replace(VHDX_REFS + WARNING, WARNING + VHDX_REFS)),
            ("warning on NTFS volume", VHDX_REFS_SKIP_LOG.replace(VHDX_REFS, VHDX_REFS.replace("ReFS", "NTFS"))),
            ("both partitions ran despite warning",
             VHDX_REFS_SKIP_LOG.replace(SCRATCH_PARTITION, BOTH_PARTITIONS)),
            ("scratch partition missing", VHDX_REFS_SKIP_LOG.replace(SCRATCH_SUMMARY, "")),
            ("malformed volume", VHDX_REFS_SKIP_LOG.replace("205c101e-5d1e-43bb-9056-8b2667e5ffc1", "bad-guid")),
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                windows_skip_report(log)

    def test_parser_reads_only_one_production_ignore_inventory(self):
        current = VHDX_REFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)
        self.assertEqual(windows_skip_report(current), (0, "ReFS", (3, "a" * 64)))
        for fake in (
            RUST_IGNORES + VHDX_REFS_LOG,
            VHDX_REFS_LOG.replace(COVERAGE, RUST_IGNORES + COVERAGE),
            VHDX_REFS_LOG.replace(VHDX_REFS, VHDX_REFS + RUST_IGNORES),
            current.replace("a" * 64, "a" * 63),
            current.replace(RUST_IGNORES, RUST_IGNORES * 2),
            current.replace(RUST_IGNORES, RUST_IGNORES.replace("3 (", "03 (")),
            current.replace(RUST_IGNORES, "").replace(JOB_END, NEXT_STEP + RUST_IGNORES + JOB_END),
        ):
            with self.subTest(log=fake):
                self.assertEqual(windows_skip_report(fake), (0, "ReFS", None))

    def test_self_test_only_is_not_an_observation(self):
        self.assertIsNone(windows_skip_report(SELF_TEST))
        self.assertIsNone(windows_skip_report(VHDX_SELF_TEST))
        self.assertIsNone(windows_skip_report(SELF_TEST + NEXT_STEP + COVERAGE + REFS + WARNING))
        self.assertIsNone(windows_skip_report(COVERAGE + REFS + WARNING))

    def test_malformed_or_incomplete_production_log_is_rejected(self):
        for log in (
            REFS_LOG.replace("= 2463", "= 9999"),
            REFS_LOG.replace("no overlaps", "no overlaps maybe"),
            REFS_LOG.replace("skipping 232", "skipping 233"),
            REFS_LOG.replace("skipping 232", "skipping -232"),
            REFS_LOG.replace("/533", "/532"),
            REFS_LOG.replace(WARNING, WARNING + WARNING),
            REFS_LOG.replace(REFS, NTFS),
            REFS_LOG.replace(REFS, ""),
            REFS_LOG.replace(WARNING, ""),
            NTFS_LOG.replace(NTFS_START, NEXT_STEP + NTFS_START),
            REFS_LOG.replace(JOB_END, NTFS_START + JOB_END),
            VHDX_REFS_LOG.replace(NTFS_START, ""),
            VHDX_REFS_LOG.replace("205c101e-5d1e-43bb-9056-8b2667e5ffc1", "bad-guid"),
        ):
            with self.subTest(log=log), self.assertRaises(ValueError):
                windows_skip_report(log)

    def test_five_runs_keep_refs_maximum_across_newer_ntfs_runs(self):
        runs = [{"id": n, "run_number": n, "run_attempt": 1} for n in range(1, 8)]
        runs.append({"id": 7, "run_number": 7, "run_attempt": 2})
        logs = {1: REFS_LOG, 3: REFS_LOG, 4: REFS_LOG, 5: VHDX_REFS_LOG}

        def observe(run_id, attempt):
            self.assertEqual(attempt, 2 if run_id == 7 else 1)
            skipped, fs, _ = windows_skip_report(logs.get(run_id, VHDX_NTFS_LOG))
            return {"skipped": skipped, "filesystem": fs}

        with patch("collect_ci.windows_skip_observation", side_effect=observe):
            value, details = collect_windows_skips(runs)
            self.assertEqual(value, 232)
            self.assertEqual([sample["run_id"] for sample in details["samples"]], [7, 6, 5, 4, 3])
            runs.extend({"id": n, "run_number": n, "run_attempt": 1} for n in (8, 9))
            self.assertEqual(collect_windows_skips(runs)[0], 0)
            runs.append({"id": 10, "run_number": 10, "run_attempt": 1})
            value, details = collect_windows_skips(runs)
            self.assertIsNone(value)
            self.assertIn("No production Windows nextest report from a ReFS runner", details["reason"])

    def test_malformed_sample_cannot_be_used_to_confirm_zero(self):
        rows = [{"id": n, "run_number": n, "run_attempt": 1} for n in (1, 2)]

        def observe(run_id, _attempt):
            if run_id == 2:
                raise ValueError("Invalid Windows nextest skip warning")
            return {"skipped": 0, "filesystem": "ReFS"}

        with patch("collect_ci.windows_skip_observation", side_effect=observe):
            value, details = collect_windows_skips(rows)
        self.assertIsNone(value)
        self.assertEqual(details["samples"][0]["reason"], "Invalid Windows nextest skip warning")

    def test_attempt_uses_only_the_completed_windows_job_available_at_that_attempt(self):
        job = {"id": 81, "name": WINDOWS_RUST_JOB, "status": "completed", "run_attempt": 1, "runner_id": 7,
               "started_at": "2026-12-02T02:00:00Z", "steps": []}
        payload = {
            "listed": 3, "total_count": 3, "attempts": [1, 2, 3],
            "windows": [job, job | {"id": 83, "run_attempt": 3}],
        }
        with patch("collect_ci.gh_json", return_value=payload) as api, \
             patch("collect_ci.gh_job_log", return_value=REFS_LOG) as log:
            self.assertEqual(windows_skip_observation(42, 2), {
                "job_id": 81, "job_attempt": 1, "skipped": 232, "filesystem": "ReFS", "rust_ignored": None,
            })
            self.assertEqual(api.call_args.args[0], "runs/42/jobs?filter=all&per_page=100")
            log.assert_called_once_with(81)

    def test_shard_skip_reports_use_each_latest_job_and_require_both_logs(self):
        base = {"status": "completed", "run_attempt": 1, "runner_id": 7,
                "started_at": "2026-12-02T02:00:00Z", "steps": []}
        left = base | {"id": 81, "name": WINDOWS_RUST_SHARDS[0]}
        right = base | {"id": 82, "name": WINDOWS_RUST_SHARDS[1]}
        retried = right | {"id": 83, "run_attempt": 2}
        payload = {
            "listed": 3, "total_count": 3, "attempts": [1, 2],
            "windows": [left, right, retried],
        }
        with patch("collect_ci.gh_json", return_value=payload):
            with patch("collect_ci.gh_job_log", side_effect=[REFS_LOG, VHDX_NTFS_LOG]) as log:
                result = windows_skip_observation(42, 2)
                self.assertEqual([call.args[0] for call in log.call_args_list], [81, 83])
                self.assertEqual([(job["job_id"], job["job_attempt"]) for job in result["shards"]],
                                 [(81, 1), (83, 2)])
                self.assertEqual((result["skipped"], result["filesystem"]), (232, "ReFS"))
            with patch("collect_ci.gh_job_log", return_value=REFS_LOG):
                self.assertEqual(windows_skip_observation(42, 2)["skipped"], 464)
            with patch("collect_ci.gh_job_log", side_effect=[VHDX_REFS_LOG, SELF_TEST]):
                self.assertIsNone(windows_skip_observation(42, 2)["skipped"])
            payload["windows"] = [left]
            with self.assertRaisesRegex(ValueError, "Incomplete or mixed"):
                windows_skip_observation(42, 2)

    def test_nonexistent_attempt_cannot_reuse_an_earlier_windows_job(self):
        job = {"id": 81, "status": "completed", "run_attempt": 1, "runner_id": 7,
               "started_at": "2026-12-02T02:00:00Z", "steps": []}
        payload = {"listed": 1, "total_count": 1, "attempts": [1], "windows": [job]}
        with patch("collect_ci.gh_json", return_value=payload), patch("collect_ci.gh_job_log") as log:
            with self.assertRaisesRegex(ValueError, "Requested CI attempt does not exist"):
                windows_skip_observation(42, 999)
            log.assert_not_called()

    def test_logs_follow_signed_redirect_without_forwarding_job_token(self):
        response = log_response(VHDX_REFS_LOG.encode())
        with (
            patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
            patch("collect_ci.subprocess.Popen", side_effect=AssertionError("hosted fetch must use Python HTTP")),
            patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), response]) as open_url,
        ):
            self.assertEqual(windows_skip_report(fetch_job_log(81).decode()), (0, "ReFS", None))
        api_request, blob_request = [call.args[0] for call in open_url.call_args_list]
        self.assertEqual(api_request.full_url, JOB_LOG_URL)
        self.assertEqual(api_request.get_header("Authorization"), "Bearer fixture-token")
        self.assertEqual(blob_request.full_url, STORAGE_URL)
        self.assertIsNone(blob_request.get_header("Authorization"))
        self.assertTrue(response.closed)

    def test_log_fetch_errors_report_stage_and_status_without_body_or_url(self):
        for outcome, operation, status in (
            ([HTTPError(JOB_LOG_URL, 403, "private detail", {}, io.BytesIO(b"private body"))],
             "Request Windows Rust job log URL", 403),
            ([signed_redirect(), HTTPError(STORAGE_URL, 404, "private detail", {}, io.BytesIO(b"private body"))],
             "Download Windows Rust job log", 404),
            ([signed_redirect("https://other.invalid/log?sig=fixture-signature")],
             "Validate Windows Rust job log redirect", 302),
            ([HTTPError(JOB_LOG_URL, 302, "Found", Message(), io.BytesIO())],
             "Windows Rust job log redirect missing Location header", 302),
            ([signed_redirect(), TimeoutError("private detail")], "Download Windows Rust job log timed out", None),
        ):
            with (
                self.subTest(operation=operation),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("urllib.request.OpenerDirector.open", side_effect=outcome) as open_url,
                self.assertRaises(JobLogFetchError) as failure,
            ):
                fetch_job_log(81)
            self.assertEqual(failure.exception.status, status)
            self.assertEqual(str(failure.exception), operation if status is None else f"{operation} (HTTP {status})")
            self.assertEqual(open_url.call_count, len(outcome))

    def test_reported_header_defects_stop_the_fetch_at_either_hop(self):
        for storage in (False, True):
            api = signed_redirect()
            responses = [api, log_response(b"")] if storage else [api]
            response = responses[-1]
            response.headers.defects.append(MessageDefect("private detail"))
            operation = "Download Windows Rust job log" if storage else "Request Windows Rust job log URL"
            with (
                self.subTest(operation=operation),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("urllib.request.OpenerDirector.open", side_effect=responses) as open_url,
                patch.object(response, "read") as read,
                self.assertRaises(JobLogFetchError) as failure,
            ):
                fetch_job_log(81)
            self.assertEqual(str(failure.exception), f"{operation} (HTTP {response.status})")
            self.assertEqual(open_url.call_count, len(responses))
            read.assert_not_called()
            self.assertTrue(response.closed)

    def test_wire_header_syntax_is_checked_on_both_connections(self):
        storage = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
        for field in (b"Missing colon\r\n", b"X-Note: first\r\n second\r\n", b"X-Note:\r\n\tsecond\r\n"):
            for hop in (0, 1):
                with self.subTest(field=field, hop=hop), ExitStack() as stack:
                    replies = [REDIRECT_HEAD, storage][:hop + 1]
                    replies[hop] += field
                    sockets, read = stage_job_log_wire(stack, [reply + b"\r\n" for reply in replies])
                    with self.assertRaises(JobLogFetchError) as failure:
                        fetch_job_log(81)
                    operation = "Download Windows Rust job log" if hop else "Request Windows Rust job log URL"
                    self.assertEqual(failure.exception.operation, operation)
                    self.assertFalse(sockets)
                    read.assert_not_called()

    def test_malformed_header_outranks_framing_on_both_wire_hops(self):
        # hop 0 is the redirect and does not check framing, so these bytes alone open the signed log.
        malformed = (
            ("missing colon", b"Missing colon\r\n"),
            ("invalid name", b"Bad Name: value\r\n"),
            ("obs-fold", b"X-Note: first\r\n second\r\n"),
            ("obs-fold tab", b"X-Note:\r\n\tsecond\r\n"),
            ("bare cr", b"X-Note: bad\rvalue\r\n"),
        )
        for header_name, header in malformed:
            for framing_name, framing_headers, body, _message in JOB_LOG_FRAMING:
                for hop in (0, 1):
                    with self.subTest(header=header_name, framing=framing_name, hop=hop), ExitStack() as stack:
                        status = REDIRECT_HEAD if hop == 0 else STORAGE_HEAD
                        replies = [status + framing_headers + header + b"\r\n" + body]
                        if hop == 1:
                            replies.insert(0, REDIRECT_HEAD + b"\r\n")
                        sockets, read = stage_job_log_wire(stack, replies)
                        with self.assertRaises(JobLogFetchError) as failure:
                            fetch_job_log(81)
                        operation = "Download Windows Rust job log" if hop else "Request Windows Rust job log URL"
                        self.assertEqual(str(failure.exception), operation)
                        self.assertIsNone(failure.exception.status)
                        self.assertFalse(sockets)
                        read.assert_not_called()

    def test_framing_only_wire_follows_the_redirect_and_rejects_the_log(self):
        for framing_name, framing_headers, body, message in JOB_LOG_FRAMING:
            framed = framing_headers + b"\r\n" + body
            with self.subTest(framing=framing_name, hop=0), ExitStack() as stack:
                sockets, _read = stage_job_log_wire(
                    stack, [REDIRECT_HEAD + framed, WIRE_LOG_RESPONSE], stub_read=False)
                self.assertEqual(fetch_job_log(81), WIRE_LOG)
                self.assertFalse(sockets)
            stub_read = framing_name != "truncated body"
            with self.subTest(framing=framing_name, hop=1), ExitStack() as stack:
                sockets, read = stage_job_log_wire(
                    stack, [REDIRECT_HEAD + b"\r\n", STORAGE_HEAD + framed], stub_read=stub_read)
                with self.assertRaises(JobLogFetchError) as failure:
                    fetch_job_log(81)
                self.assertEqual(failure.exception.status, 200)
                self.assertEqual(str(failure.exception), f"{message} (HTTP 200)")
                self.assertFalse(sockets)
                if stub_read:
                    read.assert_not_called()

    def test_log_download_reads_exact_length_in_bounded_blocks(self):
        body = VHDX_REFS_LOG.encode()
        response = log_response(body)
        with (
            patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}),
            patch("collect_ci.subprocess.check_output", return_value=b"fixture-local-token\n") as credential,
            patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), response]),
            patch.object(response, "read", wraps=response.read) as read,
            patch("collect_ci.JOB_LOG_READ_SIZE", 128),
        ):
            self.assertEqual(fetch_job_log(81), body)
        self.assertEqual(credential.call_args.args[0], ["gh", "auth", "token", "--hostname", "github.com"])
        sizes = [call.args[0] for call in read.call_args_list]
        self.assertGreater(len(sizes), 1)
        self.assertEqual(sum(sizes), len(body))
        self.assertEqual(max(sizes), 128)
        self.assertTrue(response.closed)

    def test_truncated_log_with_coverage_cannot_pass_the_fetch(self):
        body = VHDX_REFS_LOG.encode()
        # The full job text can still be part of an incomplete HTTP response.
        self.assertEqual(windows_skip_report(body.decode()), (0, "ReFS", None))
        response = wire_response(f"Content-Length: {len(body) + 100}\r\n".encode(), body)
        with (
            patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
            patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), response]),
            patch("collect_ci.JOB_LOG_READ_SIZE", 128),
            self.assertRaisesRegex(JobLogFetchError, "Incomplete Windows Rust job log body"),
        ):
            fetch_job_log(81)

    def test_transfer_encoding_is_rejected_before_reading_the_body(self):
        for headers in (
            b"Transfer-Encoding: chunked\r\n",
            b"Transfer-Encoding: identity\r\n",
            b"Transfer-Encoding:\r\n",
            b"Content-Length: 0\r\nTransfer-Encoding: gzip, chunked\r\n",
        ):
            response = wire_response(headers, b"")
            with (
                self.subTest(headers=headers),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), response]),
                patch.object(response, "read") as read,
                self.assertRaisesRegex(JobLogFetchError, "Unexpected Transfer-Encoding"),
            ):
                fetch_job_log(81)
            read.assert_not_called()

    def test_invalid_content_lengths_are_rejected_before_reading_the_body(self):
        for headers, message in (
            (b"", "Expected exactly one"),
            (b"Content-Length: 1\r\nContent-Length: 1\r\n", "Expected exactly one"),
            (b"Content-Length: 1\r\nContent-Length: 2\r\n", "Expected exactly one"),
            (b"Content-Length: -1\r\n", "Invalid Windows Rust job log Content-Length"),
            (b"Content-Length: +1\r\n", "Invalid Windows Rust job log Content-Length"),
            (b"Content-Length: 1, 1\r\n", "Invalid Windows Rust job log Content-Length"),
            (b"Content-Length: invalid\r\n", "Invalid Windows Rust job log Content-Length"),
            (f"Content-Length: {MAX_JOB_LOG_BYTES + 1}\r\n".encode(), "exceeds the read limit"),
        ):
            response = wire_response(headers, b"")
            with (
                self.subTest(headers=headers),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), response]),
                patch.object(response, "read") as read,
                self.assertRaisesRegex(JobLogFetchError, message),
            ):
                fetch_job_log(81)
            read.assert_not_called()

    def test_well_framed_log_without_terminal_output_cannot_report_zero(self):
        for log, message in (
            (VHDX_REFS_LOG.removesuffix(JOB_END), "Missing Windows Rust job teardown marker"),
            (VHDX_REFS_LOG.rstrip("\n"), "Missing Windows Rust job teardown marker"),
            (VHDX_REFS_LOG.replace(NTFS_SUMMARY, ""), "Missing completion summaries"),
            (VHDX_REFS_LOG.replace(SCRATCH_SUMMARY, ""), "Unexpected Windows nextest partition start"),
        ):
            with (
                self.subTest(message=message),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), log_response(log.encode())]),
                self.assertRaisesRegex(ValueError, message),
            ):
                windows_skip_report(fetch_job_log(81).decode())

    def test_slow_drip_body_hits_the_total_deadline(self):
        with tempfile.TemporaryDirectory() as scratch:
            worker = Path(scratch) / "slow_fetch.py"
            started = Path(scratch) / "body-started"
            worker.write_text(f"""
import sys
import time
from email.message import Message
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, {str(Path(__file__).parent)!r})
from test_windows_skips import signed_redirect
from collect_ci import write_job_log

class SlowLog:
    status = 200
    length = 500
    headers = Message()
    headers["Content-Length"] = "500"

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def read(self, limit):
        body = bytearray()
        for index in range(500):
            time.sleep(0.01)
            body.append(65)
            if index == 4:
                Path({str(started)!r}).touch()
        return bytes(body)

with patch("urllib.request.OpenerDirector.open", side_effect=[signed_redirect(), SlowLog()]):
    sys.exit(write_job_log(81))
""", encoding="utf-8")
            with (
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
                patch("collect_ci.__file__", str(worker)),
                patch("collect_ci.JOB_LOG_DEADLINE", 2),
                self.assertRaisesRegex(JobLogFetchError, "Fetch Windows Rust job log timed out"),
            ):
                gh_job_log(81)
            self.assertTrue(started.exists(), "deadline fired before the worker received several bytes")

    def test_four_and_eight_shard_layouts_read_every_shard_and_skip_the_build_and_checks_jobs(self):
        base = {"status": "completed", "run_attempt": 1, "runner_id": 7,
                "started_at": "2026-12-02T02:00:00Z", "steps": []}
        refs = REFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)
        ntfs = VHDX_NTFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)

        def observe(windows, logs):
            payload = {"listed": len(windows), "total_count": len(windows), "attempts": [1], "windows": windows}
            with patch("collect_ci.gh_json", return_value=payload), \
                    patch("collect_ci.gh_job_log", side_effect=logs) as log:
                result = windows_skip_observation(42, 1)
            return [call.args[0] for call in log.call_args_list], result

        for layout, count in ((WINDOWS_RUST_FOUR_ARCHIVED, 4), (WINDOWS_RUST_EIGHT_ARCHIVED, 8)):
            with self.subTest(count=count):
                jobs = [base | {"id": index, "name": name} for index, name in enumerate(layout, 1)]
                read, result = observe(jobs, [ntfs, refs] * (count // 2))
                self.assertEqual(read, list(range(2, count + 2)))
                self.assertEqual((result["skipped"], result["filesystem"], result["rust_ignored"]),
                                 (232 * (count // 2), "ReFS", 3))
                for index in range(count):
                    logs = [ntfs] * count
                    logs[index] = ntfs.replace("a" * 64, "b" * 64)
                    self.assertIsNone(observe(jobs, logs)[1]["rust_ignored"])
                    with self.assertRaisesRegex(ValueError, "Incomplete or mixed"):
                        observe([job for job in jobs if job["id"] != index + 2], [])

    def test_full_ignore_inventories_agree_once_without_hiding_a_missing_partition(self):
        base = {"status": "completed", "run_attempt": 1, "runner_id": 7,
                "started_at": "2026-12-02T02:00:00Z", "steps": []}
        jobs = [base | {"id": index, "name": name} for index, name in enumerate(WINDOWS_RUST_SHARDS, 1)]
        payload = {"listed": 2, "total_count": 2, "attempts": [1], "windows": jobs}
        left = VHDX_REFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)
        right = VHDX_NTFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)
        omitted = REFS_LOG.replace(COVERAGE, COVERAGE + RUST_IGNORES)
        empty = f"Windows nextest Rust ignores: 0 (sha256 {sha256(b'').hexdigest()})\n"
        with patch("collect_ci.gh_json", return_value=payload):
            for case, first, second, expected in (
                ("agree", left, right, (0, 3)),
                ("different digest", left, right.replace("a" * 64, "b" * 64), (0, None)),
                ("missing", left, VHDX_NTFS_LOG, (0, None)),
                ("agree with omissions", omitted, right, (232, 3)),
                ("same digest, different count", omitted, right.replace("ignores: 3", "ignores: 4"), (232, None)),
                ("missing with omissions", omitted, VHDX_NTFS_LOG, (232, None)),
                ("empty inventory", omitted.replace(RUST_IGNORES, empty), right.replace(RUST_IGNORES, empty), (232, 0)),
                ("vhdx agree with omissions", VHDX_REFS_SKIP_LOG, right, (232, 3)),
                ("vhdx different digest with omissions", VHDX_REFS_SKIP_LOG,
                 right.replace("a" * 64, "b" * 64), (232, None)),
                ("vhdx missing with omissions", VHDX_REFS_SKIP_LOG, VHDX_NTFS_LOG, (232, None)),
                ("vhdx empty inventory", VHDX_REFS_SKIP_LOG.replace(RUST_IGNORES, empty),
                 right.replace(RUST_IGNORES, empty), (232, 0)),
            ):
                with self.subTest(case=case), patch("collect_ci.gh_job_log", side_effect=[first, second]):
                    result = windows_skip_observation(42, 1)
                    self.assertEqual((result["skipped"], result["rust_ignored"]), expected)
            incomplete = right.replace(NTFS_START + NTFS_SUMMARY, "")
            with (patch("collect_ci.gh_job_log", side_effect=[left, incomplete]),
                  self.assertRaisesRegex(ValueError, "Missing completion summaries")):
                windows_skip_observation(42, 1)

    @unittest.skipUnless(shutil.which("pwsh"), "run-windows-nextest.ps1 needs PowerShell 7")
    def test_emitter_hashes_empty_input_for_zero_ignores_and_collector_reads_its_line(self):
        empty = run_windows_nextest_emitter([])
        self.assertEqual(empty, [f"Windows nextest Rust ignores: 0 (sha256 {EMPTY_SHA256})"])
        self.assertEqual(windows_skip_report(VHDX_REFS_SKIP_LOG.replace(RUST_IGNORES, empty[0] + "\n")),
                         (232, "ReFS", (0, EMPTY_SHA256)))
        # Control: the same framing over two identities, sorted ordinally and joined without
        # a trailing newline, so the zero case is the empty join rather than a special case.
        ignored = [("arxd::integration", "fixture_child"), ("arxd", "z_ignored")]
        rows = "\n".join(sorted(f"{suite}\t{test}" for suite, test in ignored)).encode()
        self.assertEqual(run_windows_nextest_emitter(ignored),
                         [f"Windows nextest Rust ignores: 2 (sha256 {sha256(rows).hexdigest()})"])

    def test_guard_rejects_one_extra_skip_and_accepts_zero(self):
        row = load_snapshot(ROOT / "metrics/baseline.json")[WINDOWS_SKIP_METRIC]
        self.assertEqual((row["status"], row["noise_band"]), ("measured", 0))
        for cap, count, status in [(232, 0, 0), (232, 232, 0), (232, 233, 1), (0, 1, 1)]:
            out, errors = io.StringIO(), io.StringIO()
            with (
                self.subTest(cap=cap, count=count),
                patch("ratchet.load_snapshot", return_value={WINDOWS_SKIP_METRIC: row | {"value": cap}}),
                patch("ratchet.windows_skip_observation",
                      return_value={"job_id": 81, "skipped": count, "rust_ignored": 3}),
                redirect_stdout(out),
                redirect_stderr(errors),
            ):
                self.assertEqual(check_windows_skips(ROOT, 42, 2), status)
            self.assertIn(f"{WINDOWS_SKIP_METRIC}: {cap} -> {count}", out.getvalue())
            self.assertIn("runnable NTFS tests omitted", out.getvalue())
            self.assertIn("Windows Rust ignores: 3", out.getvalue())
            self.assertEqual(WINDOWS_SKIP_METRIC in errors.getvalue(), bool(status))

    def test_guard_reports_historical_ignores_as_unmeasured(self):
        out = io.StringIO()
        with (patch("ratchet.windows_skip_observation", return_value={"job_id": 81, "skipped": 0}),
              redirect_stdout(out)):
            self.assertEqual(check_windows_skips(ROOT, 42, 1), 0)
        self.assertIn("Windows Rust ignores: unmeasured", out.getvalue())

    def test_guard_requires_production_evidence(self):
        with patch("ratchet.windows_skip_observation", return_value={"job_id": 81, "skipped": None}), \
             self.assertRaisesRegex(ValueError, "no production nextest report"):
            check_windows_skips(ROOT, 42, 1)
