"""Only synthetic process results. Never access a host account or bus here."""

import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import compare


ROW = f"test {compare.TEST} ... ok\n".encode()


def result(code=0, row=ROW, stages=compare.STAGES):
    return subprocess.CompletedProcess([], code, row, b"\n".join(stages) + b"\nprivate text\n")


class HostComparison(unittest.TestCase):
    def test_success_requires_one_exact_test_and_ordered_completion(self):
        self.assertEqual(compare.outcome(result()), "BUS_DISCOVERY_PASS")
        for bad in (result(row=b"running 0 tests"), result(row=ROW * 2),
                    result(stages=compare.STAGES[:-1]), result(stages=compare.STAGES[::-1]),
                    result(stages=compare.STAGES * 2)):
            self.assertEqual(compare.outcome(bad), "BUS_RESULT_INCOMPLETE")

    def test_failure_reports_only_the_last_ordered_stage(self):
        for end, label in enumerate(("BUS_SOCKET_FAILED", "BUS_AUTH_HELLO_FAILED",
                                     "BUS_IDENTITY_FAILED"), 1):
            self.assertEqual(compare.outcome(result(101, b"private", compare.STAGES[:end])), label)
        for stages in ((), compare.STAGES, (b"BUS_IDENTITY",)):
            self.assertEqual(compare.outcome(result(101, stages=stages)), "BUS_HARNESS_FAILED")

    def test_independent_nss_failure_and_bus_timeout_are_fatal(self):
        for process, nss, label in (
            (result(), False, "BUS_DISCOVERY_PASS\nHOST_NSS_FAILED"),
            (subprocess.TimeoutExpired("private", 1), True, "BUS_TIMEOUT\nHOST_NSS_PASS"),
        ):
            out = io.StringIO()
            with (patch.object(sys, "platform", "linux"),
                  patch.object(sys, "argv", ["compare.py", "private"]),
                  patch.object(compare.os, "getuid", return_value=1, create=True),
                  patch.object(compare.os, "geteuid", return_value=1, create=True),
                  patch.object(compare, "harness", return_value="unused"),
                  patch.object(subprocess, "run", side_effect=[process]),
                  patch.object(compare, "account", return_value=nss), redirect_stdout(out)):
                self.assertEqual(compare.main(), 1)
            self.assertEqual(out.getvalue().strip(), label)
