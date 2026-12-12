"""Check the two real input stages' acceptance criteria without invoking package code."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_inputs as check
sys.path.pop(0)


class Readback(unittest.TestCase):
    def test_both_indexes_are_required_and_a_control_cannot_stand_in_for_b(self):
        for changed, bad_path in ((False, None), (True, None),
                                  (True, "/fixture.user"), (True, "/1061.user")):
            def read(_work, _limit, _tool, _flag, command, _disk):
                name = command.removeprefix("cat /")
                source = check.account_images._userdb_tar(
                    changed=changed and f"/{name}" != bad_path)
                with check.tarfile.open(fileobj=io.BytesIO(source), mode="r:") as archive:
                    return archive.extractfile(name).read()

            with (self.subTest(changed=changed, bad_path=bad_path),
                  tempfile.TemporaryDirectory() as work,
                  patch.object(check, "run", side_effect=read) as run,
                  contextlib.redirect_stdout(io.StringIO()) as log):
                args = (Path(work), "debugfs", b"image", changed, 42)
                if bad_path:
                    self.assertRaises(ValueError, check.verify_image, *args)
                    self.assertEqual(log.getvalue(), "")
                else:
                    check.verify_image(*args)
                    self.assertEqual(run.call_count, 16)
                    self.assertNotIn("fixture", log.getvalue())

    def test_bad_ref_or_expired_clock_stops_before_staging(self):
        start = time.monotonic_ns()
        for origin, branch in ((start, "unrelated"), (start, "TEST/linux-paired-account-boots"),
                               (start - check.boots.BUDGET_NS, "test/linux-paired-account-boots")):
            env = dict(ARX_HOSTED_START_NS=str(origin), GITHUB_EVENT_NAME="pull_request",
                       GITHUB_REPOSITORY="Dytschgo/arxcovo", GITHUB_BASE_REF="main",
                       GITHUB_HEAD_REF=branch)
            with (patch.dict(os.environ, env, clear=True), patch.object(check.boots, "_host"),
                  patch.object(check.tempfile, "TemporaryDirectory") as temp,
                  contextlib.redirect_stderr(io.StringIO())):
                self.assertEqual(check.main(), 1)
                temp.assert_not_called()
