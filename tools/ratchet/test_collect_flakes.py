from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from collect_flakes import (
    A10_PREFLIGHT_ENDPOINT,
    DISPOSITION_SCHEMA,
    JOURNEY_LEDGER,
    JOURNEY_LEDGER_STATE,
    JOURNEY_STOP,
    LEGACY_SCHEMA,
    N,
    SCHEMA,
    THREE_PROBE_SCHEMA,
    PROBE_NAMES,
    PROBES,
    UNMEASURED_REASON,
    WINDOWS_OS,
    WINDOWS_PROBE_NAMES,
    WINDOWS_PROBES,
    WINDOWS_SCHEMA,
    flake_count_metric,
    is_flaky,
    is_launcher_refusal,
    iteration_record,
    main,
    parse_sweep,
    reduce_rows,
    run_sweep,
    run_windows_sweep,
    signature_for,
)
from ratchet import ROOT


HEAD = "72cf3efa60af8295a551e0270dc9a04cd39ddfa1"
RUN_ID = "46198527165"
WORKFLOW = ROOT / ".github/workflows/flake-sweep.yml"
REFUSAL = "C13 launcher refused (ValueError)"
A10_REFUSAL = "A10 launcher refused (sweep-workflow)"
C16_REFUSAL = "C16 launcher refused (runner-image)"
CAMPAIGN = "C13 first phase=campaign category=timeout"
SWEEP_COMMAND = "python3 -B tools/ratchet/collect_flakes.py sweep --output flake-sweep.json"
C13_CLEAN = "C13 teardown fixture=removed roles_removed=8 roles_retained=0 roles_unknown=0 seconds=1.234"
A10_CLEAN = 'A10 {"event":"result","mode":"build","cleanup":"confirmed"}'
A10_DRAIN = "A10 first phase=preflight-drain category=broker-drain"
C16_CLEAN = 'C16 receipt {"mode":"live","cleanup":"confirmed","first":null}'
A10_ENDPOINT_LOG = "\n".join((
    'A10 {"category":"endpoint","event":"first","path":"/private/path","phase":"preflight-setup"}',
    'A10 {"cleanup":"confirmed","event":"result","first":"endpoint","mode":"build"}',
    "TOKEN=secret",
))
A10_BUILD_ENDPOINT_LOG = "\n".join((
    'A10 {"category":"endpoint","event":"first","phase":"build-setup"}',
    'A10 {"cleanup":"confirmed","event":"result","first":"endpoint","mode":"build"}',
))
LEDGER_LOG = "\n".join((
    "test mcp::vm::selected_test::journey::closed_and_opted_in_foreground_use_the_same_native_two_golden_ledger ... FAILED",
    "thread 'tokio-runtime-worker' panicked at crates/arxd/src/mcp/vm/selected_test/journey.rs:202:21:",
    'assertion `left == right` failed: {"state":"interrupted","cleanup":"cleanup_unconfirmed","path":"D:/secret/TOKEN=nope"}',
    '  left: "interrupted"',
    ' right: "succeeded"',
))
STOP_LOG = "\n".join((
    "test mcp::vm::selected_test::journey::closed_admission_withdraws_witness_and_settles_exact_owner_stop ... FAILED",
    "thread 'tokio-runtime-worker' panicked at crates/arxd/src/mcp/vm/selected_test/journey.rs:855:6:",
    "closed-admission stop did not settle: Elapsed",
    "TOKEN=secret",
))
LEDGER_OTHER_FAILURE = "\n".join((
    "thread 'tokio-runtime-worker' panicked at crates/arxd/src/mcp/vm/selected_test/journey.rs:202:21:",
    'assertion `left == right` failed: {"state":"interrupted","reason":"different_failure"}',
    '  left: "interrupted"',
    ' right: "succeeded"',
    "unrelated teardown: cleanup_unconfirmed",
))
STOP_OTHER_MESSAGE = "\n".join((
    "diagnostic: retry deadline has elapsed",
    "thread 'tokio-runtime-worker' panicked at crates/arxd/src/mcp/vm/selected_test/journey.rs:855:6:",
    "closed admission ended for another reason",
))


def pattern(signature):
    return [signature] * N


def fail_then_pass(signature):
    return [signature, *([None] * (N - 1))]


def rows_for(outcomes):
    rows = []
    sequences = {name: outcomes.get(name, pattern(None)) for name in PROBE_NAMES}
    for iteration in range(1, N + 1):
        for name in PROBE_NAMES:
            signature = sequences[name][iteration - 1]
            rows.append({
                "name": name,
                "iteration": iteration,
                "exit": 0 if signature is None else 1,
                "signature": signature,
                "refusal": is_launcher_refusal(signature),
            })
    return rows


def sweep(outcomes):
    return reduce_rows(rows_for(outcomes), head=HEAD, run_id=RUN_ID)


def windows_rows(outcomes):
    rows = []
    sequences = {name: outcomes.get(name, pattern(None)) for name in WINDOWS_PROBE_NAMES}
    for iteration in range(1, N + 1):
        for name in WINDOWS_PROBE_NAMES:
            signature = sequences[name][iteration - 1]
            rows.append({
                "name": name,
                "iteration": iteration,
                "exit": 0 if signature is None else 101,
                "signature": signature,
                "refusal": is_launcher_refusal(signature),
            })
    return rows


def windows_sweep(outcomes):
    return reduce_rows(
        windows_rows(outcomes), head=HEAD, run_id=RUN_ID, probes=WINDOWS_PROBE_NAMES,
        schema=WINDOWS_SCHEMA, os_name=WINDOWS_OS,
    )


def journey_binary(root):
    binary = root / "debug" / "deps" / ("arxd-" + ("ab" * 8) + ".exe")
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"")
    return binary


class FlakeComputationTests(unittest.TestCase):
    def test_first_pass_followed_by_same_clean_failure_is_reported_separately(self):
        failure = 'A10 {"event":"first","phase":"preflight-drain","category":"broker-drain"}'
        probes = {
            PROBES[0][1]: iter([(0, C13_CLEAN)] * N),
            PROBES[1][1]: iter([(0, A10_CLEAN)] + [(1, failure + "\n" + A10_CLEAN)] * (N - 1)),
            PROBES[2][1]: iter([(0, C16_CLEAN)] * N),
        }
        with redirect_stderr(StringIO()), patch("collect_flakes.run_probe",
                                              side_effect=lambda argv, _: next(probes[argv])):
            artifact = run_sweep(head=HEAD, run_id=RUN_ID)
        a10 = artifact["cases"][1]
        self.assertEqual((a10["pass"], a10["fail"]), (1, 19))
        self.assertTrue(a10["repeat_failure"])
        self.assertFalse(a10["fail_once_pass_once"])
        self.assertEqual(artifact["repeat_failure_count"], 1)
        self.assertEqual(artifact["fail_once_pass_once"], 0)
        metric = flake_count_metric(artifact)
        self.assertEqual(metric["value"], 0)
        self.assertEqual(metric["details"]["repeat_failure_count"], 1)
        self.assertTrue(metric["details"]["cases"][1]["repeat_failure"])
        self.assertEqual(metric["details"]["cases"][1]["signatures"], [A10_DRAIN])

    def test_repeat_failure_requires_all_repeats_to_fail_with_the_same_signature(self):
        for tail in (None, A10_REFUSAL, "A10 first phase=cleanup category=broker-drain"):
            with self.subTest(tail=tail):
                artifact = sweep({PROBE_NAMES[1]: [None] + [A10_DRAIN] * (N - 2) + [tail]})
                self.assertFalse(artifact["cases"][1]["repeat_failure"])
                self.assertEqual(artifact["fail_once_pass_once"], 1)

        rows = rows_for({PROBE_NAMES[1]: [None] + [A10_DRAIN] * (N - 1)})
        rows[-2].update(disposition="contaminated")
        artifact = reduce_rows(rows, head=HEAD, run_id=RUN_ID)
        self.assertFalse(artifact["cases"][1]["repeat_failure"])
        self.assertEqual(artifact["cases"][1]["contaminated"], 1)

    def test_cleanup_aware_historical_artifact_validates_then_reclassifies(self):
        artifact = sweep({PROBE_NAMES[1]: [None] + [A10_DRAIN] * (N - 1)})
        historical = json.loads(json.dumps(artifact))
        historical["schema"] = DISPOSITION_SCHEMA
        historical["fail_once_pass_once"] = 1
        del historical["repeat_failure_count"]
        for case in historical["cases"]:
            del case["repeat_failure"]
        historical["cases"][1]["fail_once_pass_once"] = True
        self.assertEqual(parse_sweep(historical), artifact)
        self.assertEqual(flake_count_metric(historical)["value"], 0)
        historical["fail_once_pass_once"] = 0
        with self.assertRaisesRegex(ValueError, "fail_once_pass_once"):
            parse_sweep(historical)

    def test_parser_checks_repeat_failure_fields(self):
        artifact = sweep({PROBE_NAMES[1]: [None] + [A10_DRAIN] * (N - 1)})
        with self.assertRaisesRegex(ValueError, "repeat_failure_count"):
            parse_sweep({**artifact, "repeat_failure_count": 0})
        artifact["cases"][1]["repeat_failure"] = False
        with self.assertRaisesRegex(ValueError, "case summary"):
            parse_sweep(artifact)

    def test_campaign_failure_then_pass_counts_and_steady_results_do_not(self):
        self.assertTrue(is_flaky(1, 19))
        self.assertTrue(is_flaky(1, 1))
        self.assertFalse(is_flaky(20, 0))
        self.assertFalse(is_flaky(0, 20))

        artifact = sweep({PROBE_NAMES[0]: fail_then_pass(CAMPAIGN)})
        self.assertEqual(artifact["fail_once_pass_once"], 1)
        case = artifact["cases"][0]
        self.assertEqual(case["fail"], 1)
        self.assertEqual(case["pass"], 19)
        self.assertEqual(case["refused"], 0)
        self.assertTrue(case["measured"])
        self.assertTrue(case["fail_once_pass_once"])
        self.assertEqual(case["signatures"], [CAMPAIGN])
        self.assertEqual(case["diagnostics"], [])
        self.assertFalse(case["iterations"][0]["pass"])
        self.assertFalse(case["iterations"][0]["refusal"])
        self.assertTrue(case["iterations"][1]["pass"])
        self.assertEqual(parse_sweep(artifact)["fail_once_pass_once"], 1)
        row = flake_count_metric(artifact)
        self.assertEqual(row["status"], "measured")
        self.assertEqual(row["value"], 1)
        self.assertEqual(row["measured_at_commit"], HEAD)

    def test_three_probe_counts_and_legacy_c13_artifact(self):
        c13, a10, c16 = PROBE_NAMES
        artifact = sweep({
            c13: fail_then_pass(CAMPAIGN),
            a10: pattern(A10_REFUSAL),
            c16: fail_then_pass("C16 first phase=activation category=anchor-client-refusal"),
        })
        self.assertEqual(artifact["schema"], SCHEMA)
        self.assertEqual([case["name"] for case in artifact["cases"]], list(PROBE_NAMES))
        self.assertEqual([case["measured"] for case in artifact["cases"]], [True, False, True])
        self.assertEqual(artifact["cases"][1]["diagnostics"], [A10_REFUSAL])
        self.assertEqual(flake_count_metric(artifact)["value"], 2)
        previous = json.loads(json.dumps(artifact))
        previous["schema"] = THREE_PROBE_SCHEMA
        for case in previous["cases"]:
            del case["contaminated"], case["unmeasured"]
            for item in case["iterations"]:
                del item["disposition"]
        self.assertEqual(flake_count_metric(previous)["value"], 2)
        c13_only = {**previous, "cases": previous["cases"][:1], "fail_once_pass_once": 1}
        with self.assertRaisesRegex(ValueError, "cases"):
            parse_sweep({**c13_only, "schema": SCHEMA})
        self.assertEqual(flake_count_metric({**c13_only, "schema": LEGACY_SCHEMA})["value"], 1)

    def test_cli_record_hides_probe_output_and_reduce_counts_fail_then_pass(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            log = root / "probe.out"
            records = root / "records.jsonl"
            output = root / "flake-sweep.json"
            lines = []
            for iteration in range(1, N + 1):
                failed = iteration == 1
                log.write_text(
                    "PATH=/secret TOKEN=nope\n"
                    + (CAMPAIGN + "\n" if failed else "ok\n"),
                    encoding="utf-8",
                )
                stdout = StringIO()
                with redirect_stdout(stdout), redirect_stderr(StringIO()):
                    status = main([
                        "record", "--name", PROBE_NAMES[0], "--iteration", str(iteration),
                        "--exit", "1" if failed else "0", "--output-file", str(log),
                    ])
                self.assertEqual(status, 0)
                lines.append(stdout.getvalue())
            records.write_text(interleave_passes(lines), encoding="utf-8")
            with patch.dict(os.environ, {"GITHUB_SHA": HEAD, "GITHUB_RUN_ID": RUN_ID}):
                self.assertEqual(main(["reduce", "--records", str(records), "--output", str(output)]), 0)
            text = output.read_text(encoding="utf-8")
        self.assertNotIn("secret", text)
        self.assertNotIn("TOKEN", text)
        document = json.loads(text)
        self.assertEqual(document["fail_once_pass_once"], 1)
        self.assertEqual(document["cases"][0]["fail"], 1)
        self.assertEqual(document["cases"][0]["pass"], 19)

    def test_parser_rejects_a_count_that_treats_always_fail_as_flaky(self):
        artifact = sweep({PROBE_NAMES[0]: pattern("exit=1")})
        self.assertEqual(artifact["fail_once_pass_once"], 0)
        self.assertTrue(artifact["cases"][0]["measured"])
        self.assertEqual(artifact["cases"][0]["fail"], N)
        artifact["fail_once_pass_once"] = 1
        with self.assertRaisesRegex(ValueError, "fail_once_pass_once"):
            parse_sweep(artifact)
        row = flake_count_metric(sweep({PROBE_NAMES[0]: pattern("exit=1")}))
        self.assertEqual(row["status"], "measured")
        self.assertEqual(row["value"], 0)

    def test_refusal_mixed_with_passes_is_a_diagnostic_not_a_flake(self):
        artifact = sweep({PROBE_NAMES[0]: fail_then_pass(REFUSAL)})
        case = artifact["cases"][0]
        self.assertEqual(case["fail"], 0)
        self.assertEqual(case["pass"], N - 1)
        self.assertEqual(case["refused"], 1)
        self.assertTrue(case["measured"])
        self.assertFalse(case["fail_once_pass_once"])
        self.assertEqual(case["signatures"], [])
        self.assertEqual(case["diagnostics"], [REFUSAL])
        self.assertEqual(artifact["fail_once_pass_once"], 0)
        row = flake_count_metric(artifact)
        self.assertEqual(row["status"], "measured")
        self.assertEqual(row["value"], 0)
        self.assertEqual(row["unit"], "tests")
        self.assertEqual(row["direction"], "lower")
        self.assertIsNone(row["noise_band"])
        self.assertEqual(row["weight"], 1)
        self.assertEqual(row["source"], "nightly test repeats")
        self.assertEqual(row["measured_at_commit"], HEAD)
        self.assertEqual(row["details"]["cases"][0]["refused"], 1)
        self.assertEqual(row["details"]["cases"][0]["diagnostics"], [REFUSAL])
        self.assertEqual(row["details"]["cases"][0]["fail"], 0)

    def test_every_refusal_marks_the_probe_unmeasured(self):
        artifact = sweep({PROBE_NAMES[0]: pattern(REFUSAL)})
        case = artifact["cases"][0]
        self.assertFalse(case["measured"])
        self.assertEqual(case["fail"], 0)
        self.assertEqual(case["pass"], 0)
        self.assertEqual(case["refused"], N)
        self.assertFalse(case["fail_once_pass_once"])
        self.assertEqual(case["diagnostics"], [REFUSAL])
        self.assertEqual(artifact["fail_once_pass_once"], 0)
        case["measured"] = True
        with self.assertRaisesRegex(ValueError, "case summary"):
            parse_sweep(artifact)

    def test_all_unmeasured_probes_leave_the_flake_metric_unmeasured(self):
        row = flake_count_metric(sweep({
            PROBE_NAMES[0]: pattern(REFUSAL),
            PROBE_NAMES[1]: pattern(A10_REFUSAL),
            PROBE_NAMES[2]: pattern(C16_REFUSAL),
        }))
        self.assertEqual(row["status"], "unmeasured")
        self.assertIsNone(row["value"])
        self.assertIsNone(row["measured_at_commit"])
        self.assertEqual(row["reason"], UNMEASURED_REASON)
        self.assertEqual([case["measured"] for case in row["details"]["cases"]], [False] * 3)
        self.assertEqual([case["diagnostics"] for case in row["details"]["cases"]],
                         [[REFUSAL], [A10_REFUSAL], [C16_REFUSAL]])

    def test_timeout_stays_a_failure_when_later_iterations_refuse(self):
        # An unconfirmed C13 timeout keeps the fixed fixture roles. Later
        # role-collision refusals are diagnostics. The timeout remains the
        # failed iteration and does not make the probe unmeasured.
        outcomes = [CAMPAIGN, *([REFUSAL] * (N - 1))]
        artifact = sweep({PROBE_NAMES[0]: outcomes})
        case = artifact["cases"][0]
        self.assertEqual(case["fail"], 1)
        self.assertEqual(case["pass"], 0)
        self.assertEqual(case["refused"], N - 1)
        self.assertTrue(case["measured"])
        self.assertFalse(case["fail_once_pass_once"])
        self.assertEqual(case["signatures"], [CAMPAIGN])
        self.assertEqual(case["diagnostics"], [REFUSAL])
        self.assertEqual(case["iterations"][0]["signature"], CAMPAIGN)
        self.assertFalse(case["iterations"][0]["refusal"])
        self.assertTrue(case["iterations"][1]["refusal"])
        row = flake_count_metric(artifact)
        self.assertEqual(row["status"], "measured")
        self.assertEqual(row["value"], 0)

    def test_baseline_flake_count_stays_unmeasured(self):
        baseline = json.loads((ROOT / "metrics/baseline.json").read_text(encoding="utf-8"))
        row = baseline["metrics"]["flake_count"]
        self.assertEqual(row["status"], "unmeasured")
        self.assertIsNone(row["value"])


class SignatureTests(unittest.TestCase):
    def test_a10_and_c16_only_emit_bounded_failure_or_refusal_signatures(self):
        a10, c16 = PROBE_NAMES[1:]
        for name, prefix, payload, signature, refused in (
            (a10, "A10 ", {"event": "first", "phase": "launcher", "category": "sweep-workflow"}, A10_REFUSAL, True),
            (a10, "A10 ", {"event": "first", "phase": "stage", "category": "role-collision"},
             "A10 launcher refused (role-collision)", True),
            (a10, "A10 ", {"event": "first", "phase": "single-build", "category": "build-exit"},
             "A10 first phase=single-build category=build-exit", False),
            (c16, "C16 receipt ", {"mode": "live", "first": {"phase": "setup", "category": "runner-image"}},
             C16_REFUSAL, True),
            (c16, "C16 receipt ", {"mode": "live", "runner": {}, "first": {"phase": "setup", "category": "arena-residue"}},
             "C16 launcher refused (arena-residue)", True),
            (c16, "C16 receipt ", {"mode": "live", "runner": {}, "first": {"phase": "setup", "category": "containment"}},
             "C16 first phase=setup category=containment", False),
            (c16, "C16 receipt ", {"mode": "live", "first": {"phase": "setup", "category": "phase-deadline"}},
             "C16 first phase=setup category=phase-deadline", False),
            (c16, "C16 receipt ", {"mode": "live", "first": {"phase": "activation", "category": "anchor-client-refusal"}},
             "C16 first phase=activation category=anchor-client-refusal", False),
        ):
            with self.subTest(signature=signature):
                output = "TOKEN=secret\n" + prefix + json.dumps({**payload, "path": "/private/path"})
                record = iteration_record(name, 1, 1, output)
                self.assertEqual(record["signature"], signature)
                self.assertIs(record["refusal"], refused)
                self.assertNotIn("secret", json.dumps(record))
                self.assertNotIn("/private/path", json.dumps(record))
                self.assertIsNone(signature_for(name, 0, output))
                if refused:
                    self.assertEqual(signature_for(name, 124, output), "timeout")

    def test_preflight_endpoint_is_its_own_key_and_build_setup_is_not(self):
        record = iteration_record(PROBE_NAMES[1], 1, 1, A10_ENDPOINT_LOG)
        self.assertEqual(record["signature"], A10_PREFLIGHT_ENDPOINT)
        self.assertFalse(record["refusal"])
        stored = json.dumps(record)
        self.assertNotIn("/private/path", stored)
        self.assertNotIn("secret", stored)
        build = signature_for(PROBE_NAMES[1], 1, A10_BUILD_ENDPOINT_LOG)
        self.assertEqual(build, "A10 first phase=build-setup category=endpoint")
        self.assertNotEqual(build, A10_PREFLIGHT_ENDPOINT)
        result_only = 'A10 {"cleanup":"confirmed","event":"result","first":"endpoint","mode":"build"}'
        self.assertEqual(signature_for(PROBE_NAMES[1], 1, result_only), "exit=1")
        other = 'A10 {"category":"broker-ready-timeout","event":"first","phase":"preflight-setup"}'
        self.assertEqual(
            signature_for(PROBE_NAMES[1], 1, other),
            "A10 first phase=preflight-setup category=broker-ready-timeout",
        )

    def test_journey_logs_keep_the_known_keys_and_drop_the_panic_row(self):
        ledger = iteration_record(WINDOWS_PROBE_NAMES[0], 1, 101, LEDGER_LOG)
        self.assertEqual(ledger["signature"], JOURNEY_LEDGER)
        self.assertFalse(ledger["refusal"])
        stored = json.dumps(ledger)
        self.assertNotIn("secret", stored)
        self.assertNotIn("TOKEN", stored)
        self.assertNotIn("D:/secret", stored)
        without_cleanup = LEDGER_LOG.replace("cleanup_unconfirmed", "cleanup_confirmed")
        self.assertEqual(signature_for(WINDOWS_PROBE_NAMES[0], 101, without_cleanup), JOURNEY_LEDGER_STATE)
        debug_form = LEDGER_LOG.replace('left: "interrupted"', 'left: String("interrupted")').replace(
            'right: "succeeded"', 'right: String("succeeded")')
        self.assertEqual(signature_for(WINDOWS_PROBE_NAMES[0], 101, debug_form), JOURNEY_LEDGER)
        stop = iteration_record(WINDOWS_PROBE_NAMES[1], 2, 101, STOP_LOG)
        self.assertEqual(stop["signature"], JOURNEY_STOP)
        self.assertNotIn("secret", json.dumps(stop))
        self.assertEqual(signature_for(WINDOWS_PROBE_NAMES[1], 101, "TOKEN=secret\n"), "exit=101")
        self.assertIsNone(signature_for(WINDOWS_PROBE_NAMES[0], 0, LEDGER_LOG))

    def test_journey_evidence_stays_inside_the_panic_message(self):
        ledger, stop = WINDOWS_PROBE_NAMES
        self.assertEqual(signature_for(ledger, 101, LEDGER_OTHER_FAILURE), JOURNEY_LEDGER_STATE)
        self.assertNotIn("cleanup-unconfirmed", signature_for(ledger, 101, LEDGER_OTHER_FAILURE))
        self.assertEqual(signature_for(ledger, 101, LEDGER_LOG + "\nunrelated teardown: cleanup_confirmed"), JOURNEY_LEDGER)
        self.assertEqual(signature_for(stop, 101, STOP_OTHER_MESSAGE), "exit=101")
        self.assertEqual(
            signature_for(stop, 101, "diagnostic: retry deadline has elapsed\n" + STOP_LOG),
            JOURNEY_STOP,
        )
        later_elapsed = "\n".join((
            "thread 'tokio-runtime-worker' panicked at crates/arxd/src/mcp/vm/selected_test/journey.rs:855:6:",
            "closed admission ended for another reason",
            "diagnostic: retry deadline has elapsed",
        ))
        self.assertEqual(signature_for(stop, 101, later_elapsed), "exit=101")

    def test_container_logs_reject_malformed_or_free_form_diagnostics(self):
        for name, output in (
            (PROBE_NAMES[1], 'A10 {"event":"first","phase":"launcher","category":"/private/path"}'),
            (PROBE_NAMES[2], 'C16 receipt {"mode":"live","first":[]}'),
            (PROBE_NAMES[2], 'C16 receipt {"mode":"dry","first":{"phase":"setup","category":"runner-image"}}'),
            (PROBE_NAMES[2], "C16 receipt invalid JSON"),
        ):
            with self.subTest(output=output):
                self.assertEqual(signature_for(name, 1, output), "exit=1")

    def test_quarantine_is_a_pass_and_raw_output_is_not_a_signature(self):
        first = (
            "C13 first phase=join category=assertion "
            "at=m3_activation_linux.rs:1368 message=join-refused"
        )
        leaked = "PATH=/usr/bin HOME=/home/runner TOKEN=secret\n"
        quarantined = f"{first}\nC13 quarantined signature=join-refused\n{leaked}"
        self.assertIsNone(signature_for(PROBE_NAMES[0], 0, quarantined))
        passed = iteration_record(PROBE_NAMES[0], 1, 0, quarantined)
        self.assertFalse(passed["refusal"])
        self.assertIsNone(passed["signature"])
        self.assertEqual(signature_for(PROBE_NAMES[0], 1, leaked + first + "\n"), first)
        self.assertEqual(signature_for(PROBE_NAMES[0], 1, leaked), "exit=1")
        self.assertEqual(signature_for(PROBE_NAMES[0], 124, leaked), "timeout")
        timed_out = iteration_record(PROBE_NAMES[0], 2, 124, leaked)
        self.assertFalse(timed_out["refusal"])
        self.assertEqual(timed_out["signature"], "timeout")

    def test_campaign_line_beats_a_later_launcher_refusal(self):
        text = CAMPAIGN + "\n" + REFUSAL + "\nPATH=/secret\n"
        record = iteration_record(PROBE_NAMES[0], 1, 1, text)
        self.assertEqual(record["signature"], CAMPAIGN)
        self.assertFalse(record["refusal"])
        self.assertNotIn("secret", json.dumps(record))

    def test_launcher_refusal_is_a_diagnostic_signature(self):
        record = iteration_record(PROBE_NAMES[0], 4, 1, REFUSAL + "\nTOKEN=secret\n")
        self.assertTrue(record["refusal"])
        self.assertEqual(record["signature"], REFUSAL)
        self.assertNotIn("secret", json.dumps(record))


class WindowsSweepTests(unittest.TestCase):
    def test_list_windows_journeys_reports_the_sweep_selectors(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["list-windows-journeys"]), 0)
        self.assertEqual(output.getvalue().splitlines(),
                         [f"arxd {selector}" for _, selector, _ in WINDOWS_PROBES])

    def test_fail_then_pass_counts_each_journey_key(self):
        artifact = windows_sweep({
            WINDOWS_PROBE_NAMES[0]: fail_then_pass(JOURNEY_LEDGER),
            WINDOWS_PROBE_NAMES[1]: fail_then_pass(JOURNEY_STOP),
        })
        self.assertEqual(artifact["schema"], WINDOWS_SCHEMA)
        self.assertEqual(artifact["os"], WINDOWS_OS)
        self.assertEqual(artifact["fail_once_pass_once"], 2)
        self.assertEqual(parse_sweep(artifact), artifact)
        metric = flake_count_metric(artifact)
        self.assertEqual(metric["value"], 2)
        self.assertEqual(metric["details"]["os"], WINDOWS_OS)
        self.assertEqual(
            [case["signatures"] for case in metric["details"]["cases"]],
            [[JOURNEY_LEDGER], [JOURNEY_STOP]],
        )
        ubuntu = sweep({})
        self.assertEqual(ubuntu["os"], "ubuntu-24.04")
        self.assertEqual(len(ubuntu["cases"]), 3)

    def test_finished_failure_keeps_sampling_and_a_hang_stops_that_test(self):
        ledger, stop = WINDOWS_PROBE_NAMES
        calls = []

        def launch(argv, seconds):
            calls.append((argv[1], seconds))
            if argv[1].endswith("exact_owner_stop"):
                return 124, STOP_LOG.encode()
            if sum(name.endswith("two_golden_ledger") for name, _ in calls) == 1:
                return 101, LEDGER_LOG.encode()
            return 0, b"test result: ok. 1 passed"

        with tempfile.TemporaryDirectory() as scratch, redirect_stderr(StringIO()), \
                patch("collect_flakes.run_bounded", side_effect=launch):
            artifact = run_windows_sweep(head=HEAD, run_id=RUN_ID, binary=journey_binary(Path(scratch)))
        self.assertEqual([seconds for _, seconds in calls], [60, 45] + [60] * (N - 1))
        cases = {case["name"]: case for case in artifact["cases"]}
        self.assertEqual(cases[ledger]["fail"], 1)
        self.assertEqual(cases[ledger]["pass"], N - 1)
        self.assertEqual(cases[ledger]["signatures"], [JOURNEY_LEDGER])
        self.assertEqual(cases[stop]["contaminated"], 1)
        self.assertEqual(cases[stop]["unmeasured"], N - 1)
        self.assertEqual(cases[stop]["iterations"][0]["signature"], JOURNEY_STOP)
        self.assertEqual(artifact["fail_once_pass_once"], 1)
        self.assertNotIn("secret", json.dumps(artifact))

    def test_sweep_refuses_a_binary_outside_debug_deps(self):
        with tempfile.TemporaryDirectory() as scratch:
            binary = Path(scratch) / ("arxd-" + ("ab" * 8) + ".exe")
            binary.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "test binary"):
                run_windows_sweep(head=HEAD, run_id=RUN_ID, binary=binary)

    def test_cli_writes_the_windows_artifact(self):
        with tempfile.TemporaryDirectory() as scratch, \
                patch("collect_flakes.run_bounded", return_value=(0, b"test result: ok")):
            root = Path(scratch)
            output = root / "flake-sweep-windows.json"
            with redirect_stderr(StringIO()), patch.dict(os.environ, {"GITHUB_SHA": HEAD, "GITHUB_RUN_ID": RUN_ID}):
                status = main([
                    "sweep-windows", "--binary", os.fspath(journey_binary(root)),
                    "--output", os.fspath(output),
                ])
            self.assertEqual(status, 0)
            document = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], WINDOWS_SCHEMA)
        self.assertEqual(document["fail_once_pass_once"], 0)
        self.assertEqual([case["pass"] for case in document["cases"]], [N, N])


class WorkflowCommandTests(unittest.TestCase):
    def test_record_and_reduce_cli(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            log = root / "probe.out"
            records = root / "records.jsonl"
            output = root / "flake-sweep.json"
            lines = []
            for iteration in range(1, N + 1):
                refused = iteration == 1
                log.write_text(
                    "PATH=/secret TOKEN=nope\n" + (REFUSAL + "\n" if refused else "ok\n"),
                    encoding="utf-8",
                )
                completed = run_workflow_collector([
                    "record",
                    "--name", PROBE_NAMES[0],
                    "--iteration", str(iteration),
                    "--exit", "1" if refused else "0",
                    "--output-file", os.fspath(log),
                ])
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertNotIn("secret", completed.stdout)
                lines.append(completed.stdout if completed.stdout.endswith("\n") else completed.stdout + "\n")
            records.write_text(interleave_passes(lines), encoding="utf-8")
            completed = run_workflow_collector(
                ["reduce", "--records", os.fspath(records), "--output", os.fspath(output)],
                extra_env={"GITHUB_SHA": HEAD, "GITHUB_RUN_ID": RUN_ID},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            text = output.read_text(encoding="utf-8")
        self.assertNotIn("secret", text)
        self.assertNotIn("TOKEN", text)
        document = json.loads(text)
        self.assertEqual(document["fail_once_pass_once"], 0)
        self.assertEqual(document["cases"][0]["refused"], 1)
        self.assertEqual(document["cases"][0]["pass"], N - 1)
        self.assertTrue(document["cases"][0]["measured"])
        self.assertFalse(document["cases"][0]["fail_once_pass_once"])

    def test_sweep_continues_after_clean_failure_and_stops_only_dirty_probe(self):
        c13, a10, c16 = PROBE_NAMES
        a10_failure = 'A10 {"event":"first","phase":"preflight-drain","category":"broker-drain"}'
        c16_failure = "C16 receipt " + json.dumps({
            "mode": "live", "cleanup": "incomplete", "runner": {},
            "first": {"phase": "setup", "category": "OSError"},
            "setup_os_error": {"errno": 5, "source": "fixture.py", "line": 535, "path": "/private/path"},
        })
        probes = {
            PROBES[0][1]: iter([(0, C13_CLEAN)] * N),
            PROBES[1][1]: iter([(0, A10_CLEAN), (1, a10_failure + "\n" + A10_CLEAN), *([(0, A10_CLEAN)] * (N - 2))]),
            PROBES[2][1]: iter([(0, C16_CLEAN), (1, c16_failure)]),
        }
        stderr = StringIO()
        with tempfile.TemporaryDirectory() as scratch, redirect_stderr(stderr), \
             patch.dict(os.environ, {"GITHUB_SHA": HEAD, "GITHUB_RUN_ID": RUN_ID}), \
             patch("collect_flakes.run_probe", side_effect=lambda argv, _: next(probes[argv])) as launch:
            path = Path(scratch) / "flake-sweep.json"
            self.assertEqual(main(["sweep", "--output", str(path)]), 0)
            artifact = parse_sweep(json.loads(path.read_bytes()))
        self.assertEqual(launch.call_count, 2 * N + 2)
        cases = {case["name"]: case for case in artifact["cases"]}
        self.assertEqual(cases[c13]["pass"], N)
        self.assertEqual(cases[a10]["pass"], N - 1)
        self.assertEqual(cases[a10]["fail"], 1)
        self.assertEqual(cases[a10]["contaminated"], 0)
        self.assertEqual(cases[c16]["pass"], 1)
        self.assertEqual(cases[c16]["fail"], 0)
        self.assertEqual(cases[c16]["contaminated"], 1)
        self.assertEqual(cases[c16]["unmeasured"], N - 2)
        self.assertEqual(cases[c16]["iterations"][1]["disposition"], "contaminated")
        self.assertEqual(cases[c16]["iterations"][2]["disposition"], "unmeasured")
        self.assertEqual(artifact["fail_once_pass_once"], 1)
        self.assertIn("errno=5 source=fixture.py:535", stderr.getvalue())
        self.assertNotIn("/private/path", stderr.getvalue() + json.dumps(artifact))
        cases[c16]["iterations"][2]["disposition"] = "sampled"
        cases[c16]["iterations"][2]["pass"] = True
        with self.assertRaisesRegex(ValueError, "contamination order"):
            parse_sweep(artifact)

    def test_missing_cleanup_timeout_and_preexisting_state_stop_the_first_sample(self):
        outputs = [
            (0, ""),
            (124, A10_CLEAN),
            (1, 'C16 receipt {"mode":"live","cleanup":"confirmed","first":'
                '{"phase":"setup","category":"arena-residue"}}'),
        ]
        with redirect_stderr(StringIO()), patch("collect_flakes.run_probe", side_effect=outputs) as launch:
            result = run_sweep(head=HEAD, run_id=RUN_ID)
        self.assertEqual(launch.call_count, len(PROBES))
        self.assertEqual(flake_count_metric(result)["status"], "unmeasured")
        for case in result["cases"]:
            self.assertEqual(case["contaminated"], 1)
            self.assertEqual(case["unmeasured"], N - 1)
            self.assertEqual(case["pass"] + case["fail"] + case["refused"], 0)


def interleave_passes(c13_rows):
    return "".join(
        c13_row + "".join(
            json.dumps(iteration_record(name, iteration, 0, "")) + "\n" for name in PROBE_NAMES[1:]
        )
        for iteration, c13_row in enumerate(c13_rows, start=1)
    )


def run_workflow_collector(args, extra_env=None):
    """Run the collector as a subprocess.

    On this Windows checkout the `python3` alias does not start, so the second
    attempt uses the interpreter that launched the suite.
    """
    script = ["-B", "tools/ratchet/collect_flakes.py", *args]
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    programs = ["python3"]
    if sys.platform == "win32":
        programs.append(sys.executable)
    completed = None
    for program in programs:
        completed = subprocess.run(
            [program, *script],
            cwd=os.fspath(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if "was not found" not in completed.stderr and "Microsoft Store" not in completed.stderr:
            return completed
    return completed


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
        self.assertIn("CARGO_PROFILE_DEV_DEBUG: '0'", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", text)
        build_commands = (
            'cargo check --workspace --all-targets --locked --message-format=json > $messages',
            'cargo test --locked -p arxd --test m3_activation_linux --no-run',
            'cargo build --locked -p arxd --bin arxd --message-format=json-render-diagnostics > $linkMessages',
            'cargo test --locked -p arxd --lib --no-run --message-format=json-render-diagnostics > $anchorMessages',
        )
        self.assertEqual(sorted(build_commands, key=text.index), list(build_commands))
        for receipt in ("arxd-receipt.json", "c16-anchor-receipt.json"):
            self.assertIn(receipt, text)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", text)
        self.assertIn("dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8", text)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", text)
        self.assertNotIn("secrets.", text)
        self.assertEqual(N, 20)
        self.assertEqual(len(PROBES), 3)
        self.assertIn(SWEEP_COMMAND, text)
        self.assertIn("runs-on: windows-latest", text)
        self.assertIn("timeout-minutes: 30", text)
        self.assertIn("actions: read", text)
        self.assertNotIn("actions: write", text)
        self.assertIn("libsqlite3-sys-*", text)
        self.assertIn("\n  sweep-windows:\n", text)
        self.assertIn(
            'python -B tools/ratchet/collect_flakes.py sweep-windows --binary "$env:ARX_JOURNEY_TEST"',
            text,
        )
        self.assertIn("cargo test --locked -p arxd --lib --no-run --message-format=json > $messages", text)
        self.assertIn("flake-sweep-windows.json", text)
        self.assertEqual(len(WINDOWS_PROBES), 2)
        self.assertEqual([seconds for _, _, seconds in WINDOWS_PROBES], [60, 45])
        self.assertEqual(
            [selector.rsplit("::", 1)[-1] for _, selector, _ in WINDOWS_PROBES],
            [
                "closed_and_opted_in_foreground_use_the_same_native_two_golden_ledger",
                "closed_admission_withdraws_witness_and_settles_exact_owner_stop",
            ],
        )
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("sweep-windows", ci)
        for _, argv, _ in PROBES:
            if argv[0] == "env":
                self.assertIn("ARX_EXEC_QUALIFICATION_MODE: build", ci)
                argv = argv[2:]
            self.assertIn("run: " + " ".join(argv), ci)
        self.assertTrue(Path(WORKFLOW).is_file())
