import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import measure_roles as runner


class Measurements(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.parent / "arxcovo-paired-build"
        self.enterContext(patch.dict(os.environ, RUNNER_TEMP=str(self.parent),
                                     GITHUB_EVENT_NAME="pull_request", GITHUB_RUN_ATTEMPT="1"))
        self.admit = self.enterContext(patch.object(runner.stage, "_admit"))
        self.build = self.enterContext(patch.object(runner.role_build, "build_roles"))
        self.build.return_value = {"usr/libexec/arxcovo/candidate": b"test-static",
                                   "usr/libexec/arxcovo/gnu": b"test-gnu"}
        self.launch = self.enterContext(patch.object(runner.boots, "run_pair"))
        self.addCleanup(self.launch.assert_not_called)

    def test_original_budget_and_six_public_digests_only(self):
        with contextlib.redirect_stdout(io.StringIO()) as log, patch.object(runner.boots, "_left") as left:
            runner.measure(51, 101)
        self.admit.assert_called_once_with(51, 101)
        self.build.assert_called_once_with(self.path, 101)
        left.assert_called_once_with(101)
        self.assertFalse(self.path.exists())
        self.assertEqual(log.getvalue().count("sha256="), 6)
        self.assertNotIn("test-static", log.getvalue())

    def test_no_retry_or_push(self):
        for event, attempt in (("pull_request", "2"), ("push", "1")):
            with patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_RUN_ATTEMPT=attempt):
                self.assertRaises(ValueError, runner.measure, 51, 101)
        self.build.assert_not_called()

    def test_no_reuse_or_cleanup_of_existing_root(self):
        self.path.mkdir()
        self.assertRaises(FileExistsError, runner.measure, 51, 101)
        self.assertTrue(self.path.is_dir())
        self.build.assert_not_called()

    def test_incomplete_bundle_refuses_and_cleans(self):
        del self.build.return_value["usr/libexec/arxcovo/gnu"]
        self.assertRaises(ValueError, runner.measure, 51, 101)
        self.assertFalse(self.path.exists())
