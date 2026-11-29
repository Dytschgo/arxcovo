from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from collect_flakes import (
    N,
    PROBE_NAMES,
    PROBES,
    flake_count_metric,
    is_flaky,
    iteration_record,
    main,
    parse_sweep,
    reduce_rows,
    signature_for,
)
from ratchet import ROOT


HEAD = "72cf3efa60af8295a551e0270dc9a04cd39ddfa1"
RUN_ID = "46198527165"
WORKFLOW = ROOT / ".github/workflows/flake-sweep.yml"


def pattern(signature):
    return [signature] * N


def fail_then_pass(signature):
    return [signature, *([None] * (N - 1))]


def rows_for(outcomes):
    rows = []
    for iteration in range(1, N + 1):
        for name in PROBE_NAMES:
            signature = outcomes[name][iteration - 1]
            rows.append({
                "name": name,
                "iteration": iteration,
                "exit": 0 if signature is None else 1,
                "signature": signature,
            })
    return rows


class FlakeComputationTests(unittest.TestCase):
    def test_fail_then_pass_counts_and_steady_results_do_not(self):
        self.assertTrue(is_flaky(1, 19))
        self.assertTrue(is_flaky(1, 1))
        self.assertFalse(is_flaky(20, 0))
        self.assertFalse(is_flaky(0, 20))

        c13 = "C13 first phase=campaign category=timeout"
        artifact = reduce_rows(rows_for({
            PROBE_NAMES[0]: fail_then_pass(c13),
            PROBE_NAMES[1]: pattern(None),
            PROBE_NAMES[2]: pattern("exit=1"),
        }), head=HEAD, run_id=RUN_ID)
        self.assertEqual(artifact["fail_once_pass_once"], 1)
        self.assertEqual(artifact["cases"][0]["fail"], 1)
        self.assertEqual(artifact["cases"][0]["pass"], 19)
        self.assertTrue(artifact["cases"][0]["fail_once_pass_once"])
        self.assertEqual(artifact["cases"][0]["signatures"], [c13])
        self.assertFalse(artifact["cases"][0]["iterations"][0]["pass"])
        self.assertTrue(artifact["cases"][0]["iterations"][1]["pass"])
        self.assertEqual(artifact["cases"][1]["pass"], N)
        self.assertFalse(artifact["cases"][1]["fail_once_pass_once"])
        self.assertEqual(artifact["cases"][2]["fail"], N)
        self.assertFalse(artifact["cases"][2]["fail_once_pass_once"])
        self.assertEqual(parse_sweep(artifact)["fail_once_pass_once"], 1)

    def test_cli_record_hides_probe_output_and_reduce_counts_fail_then_pass(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            log = root / "probe.out"
            records = root / "records.jsonl"
            output = root / "flake-sweep.json"
            lines = []
            for iteration in range(1, N + 1):
                for name in PROBE_NAMES:
                    failed = name == PROBE_NAMES[0] and iteration == 1
                    log.write_text(
                        "PATH=/secret TOKEN=nope\n"
                        + ("C13 first phase=campaign category=timeout\n" if failed else "ok\n"),
                        encoding="utf-8",
                    )
                    stdout = StringIO()
                    with redirect_stdout(stdout), redirect_stderr(StringIO()):
                        status = main([
                            "record", "--name", name, "--iteration", str(iteration),
                            "--exit", "1" if failed else "0", "--output-file", str(log),
                        ])
                    self.assertEqual(status, 0)
                    lines.append(stdout.getvalue())
            records.write_text("".join(lines), encoding="utf-8")
            with patch.dict(os.environ, {"GITHUB_SHA": HEAD, "GITHUB_RUN_ID": RUN_ID}):
                self.assertEqual(main(["reduce", "--records", str(records), "--output", str(output)]), 0)
            text = output.read_text(encoding="utf-8")
        self.assertNotIn("secret", text)
        self.assertNotIn("TOKEN", text)
        document = json.loads(text)
        self.assertEqual(document["fail_once_pass_once"], 1)
        self.assertEqual(document["cases"][0]["fail"], 1)
        self.assertEqual(document["cases"][0]["pass"], 19)
        self.assertEqual(document["cases"][1]["pass"], N)
        self.assertEqual(document["cases"][2]["pass"], N)

    def test_two_flaky_probes_count_as_two(self):
        artifact = reduce_rows(rows_for({
            PROBE_NAMES[0]: fail_then_pass("C13 first phase=join category=assertion"),
            PROBE_NAMES[1]: ["endpoint", "endpoint", *([None] * (N - 2))],
            PROBE_NAMES[2]: pattern(None),
        }), head=HEAD, run_id=RUN_ID)
        self.assertEqual(artifact["fail_once_pass_once"], 2)
        self.assertEqual(artifact["cases"][1]["fail"], 2)
        self.assertEqual(artifact["cases"][1]["signatures"], ["endpoint"])

    def test_parser_rejects_a_count_that_treats_always_fail_as_flaky(self):
        artifact = reduce_rows(rows_for({
            name: pattern("exit=1") for name in PROBE_NAMES
        }), head=HEAD, run_id=RUN_ID)
        self.assertEqual(artifact["fail_once_pass_once"], 0)
        artifact["fail_once_pass_once"] = 3
        with self.assertRaisesRegex(ValueError, "fail_once_pass_once"):
            parse_sweep(artifact)

    def test_metric_row_uses_the_recomputed_count(self):
        artifact = reduce_rows(rows_for({
            PROBE_NAMES[0]: fail_then_pass("C13 launcher refused (ValueError)"),
            PROBE_NAMES[1]: pattern(None),
            PROBE_NAMES[2]: pattern(None),
        }), head=HEAD, run_id=RUN_ID)
        row = flake_count_metric(artifact)
        self.assertEqual(row["status"], "measured")
        self.assertEqual(row["value"], 1)
        self.assertEqual(row["unit"], "tests")
        self.assertEqual(row["direction"], "lower")
        self.assertIsNone(row["noise_band"])
        self.assertEqual(row["weight"], 1)
        self.assertEqual(row["source"], "nightly test repeats")
        self.assertEqual(row["measured_at_commit"], HEAD)
        self.assertEqual(row["details"]["cases"][0]["fail"], 1)

    def test_baseline_flake_count_stays_unmeasured(self):
        baseline = json.loads((ROOT / "metrics/baseline.json").read_text(encoding="utf-8"))
        row = baseline["metrics"]["flake_count"]
        self.assertEqual(row["status"], "unmeasured")
        self.assertIsNone(row["value"])


class SignatureTests(unittest.TestCase):
    def test_quarantine_is_a_pass_and_raw_output_is_not_a_signature(self):
        first = (
            "C13 first phase=join category=assertion "
            "at=m3_activation_linux.rs:1368 message=join-refused"
        )
        leaked = "PATH=/usr/bin HOME=/home/runner TOKEN=secret\n"
        quarantined = f"{first}\nC13 quarantined signature=join-refused\n{leaked}"
        self.assertIsNone(signature_for(PROBE_NAMES[0], 0, quarantined))
        self.assertEqual(signature_for(PROBE_NAMES[0], 1, leaked + first + "\n"), first)
        self.assertEqual(signature_for(PROBE_NAMES[0], 1, leaked), "exit=1")
        self.assertEqual(signature_for(PROBE_NAMES[0], 124, leaked), "timeout")

    def test_a10_and_c16_keep_only_the_first_failure_field(self):
        a10 = "A10 " + json.dumps({
            "event": "result", "first": "endpoint", "head": HEAD,
            "token": "secret", "cleanup": "confirmed",
        })
        self.assertEqual(signature_for(PROBE_NAMES[1], 1, a10), "endpoint")
        receipt = "C16 receipt " + json.dumps({
            "first": {"phase": "setup", "category": "phase-deadline"},
            "runner": {"image": "secret"},
            "cleanup": "confirmed",
        })
        self.assertEqual(
            signature_for(PROBE_NAMES[2], 1, receipt),
            '{"category":"phase-deadline","phase":"setup"}',
        )
        record = iteration_record(PROBE_NAMES[1], 2, 1, a10)
        self.assertEqual(record["signature"], "endpoint")
        self.assertNotIn("secret", json.dumps(record))


class WorkflowContractTests(unittest.TestCase):
    def test_schedule_is_one_ubuntu_job_and_does_not_join_main_ci(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("pull_request:", text)
        self.assertNotIn("\n  push:", text)
        self.assertIn("contents: read", text)
        self.assertIn("ubuntu-24.04", text)
        self.assertIn("timeout-minutes: 45", text)
        self.assertIn("group: flake-sweep", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertIn("cargo build --locked -p arxd --bin arxd", text)
        self.assertIn("11.3 ubuntu runner-minutes", text)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", text)
        self.assertIn("dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8", text)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", text)
        self.assertNotIn("secrets.", text)
        self.assertEqual(N, 20)
        self.assertEqual([probe[2] for probe in PROBES], [180, 120, 300])
        self.assertTrue(Path(WORKFLOW).is_file())
