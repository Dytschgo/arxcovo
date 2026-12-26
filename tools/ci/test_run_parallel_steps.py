import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("run_parallel_steps", HERE / "run-parallel-steps.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def python(name, code, **extra):
    return {"name": name, "run": [sys.executable, "-I", "-B", "-c", code], **extra}


class RunGroup(unittest.TestCase):
    def go(self, tasks, jobs=None, **environ):
        """Return (exit code, printed text). GITHUB_ACTIONS is off unless a test sets it."""
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, "utf-8", newline="\n")
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "", **environ}), contextlib.redirect_stdout(out):
            code = runner.run_group(tasks, jobs)
            out.flush()
        return code, raw.getvalue().decode().replace("\r\n", "\n")

    def test_tasks_overlap(self):
        # Each task waits for a file the other one writes: run one after another, both fail.
        with tempfile.TemporaryDirectory() as shared:
            wait = ("import pathlib, sys, time\n"
                    f"root = pathlib.Path({shared!r}); (root / %r).touch(); end = time.monotonic() + %d\n"
                    "while not (root / %r).exists():\n"
                    "    if time.monotonic() > end: sys.exit(9)\n"
                    "    time.sleep(.02)")
            tasks = [python("a", wait % ("a", 30, "b")), python("b", wait % ("b", 30, "a"))]
            self.assertEqual(self.go(tasks, 2)[0], 0)
            for name in "ab":
                (Path(shared) / name).unlink()
            code, text = self.go([python("a", wait % ("a", 0, "b")), tasks[1]], 1)
            self.assertEqual(code, 1)
            self.assertIn("a: exit code 9", text)

    def test_parallel_is_faster_than_the_sum_of_its_tasks(self):
        started = time.monotonic()
        code, _ = self.go([python(str(n), "import time; time.sleep(2)") for n in range(4)], 4)
        self.assertEqual(code, 0)
        self.assertLess(time.monotonic() - started, 6)  # 8 s one after another

    def test_each_task_has_its_own_empty_temp_directory(self):
        code = ("import os, pathlib, tempfile\n"
                "names = {os.environ[k] for k in ('TMP', 'TEMP', 'TMPDIR')}\n"
                "temp = pathlib.Path(names.pop())\n"
                "assert not names and pathlib.Path(tempfile.gettempdir()) == temp and not list(temp.iterdir())\n"
                "(temp / 'same-name').write_text('x')\n"
                "print('TEMP=%s' % temp)")
        with tempfile.TemporaryDirectory() as hosted:
            tasks = [python("a", code), python("b", code), python("c", code, temp="runner")]
            status, text = self.go(tasks, 1, GITHUB_ACTIONS="true", RUNNER_TEMP=hosted)
            self.assertEqual(status, 0, text)
            temps = [Path(line[5:]) for line in text.splitlines() if line.startswith("TEMP=")]
            self.assertEqual(len(set(temps)), 3)
            # Only the task that asked for it is under RUNNER_TEMP, and nothing is left behind.
            self.assertEqual([Path(hosted) in temp.parents for temp in temps], [False, False, True])
            self.assertFalse(any(temp.exists() for temp in temps))
            self.assertEqual(os.listdir(hosted), [])

    def test_task_environment_is_added_to_the_inherited_one_and_to_no_other_task(self):
        code = "import os; assert (os.environ.get('ARX_PER_TASK'), os.environ.get('ARX_INHERITED')) == (%r, 'kept')"
        tasks = [python("set", code % "1", env={"ARX_PER_TASK": "1"}), python("unset", code % None)]
        self.assertEqual(self.go(tasks, ARX_INHERITED="kept")[0], 0)

    def test_one_failure_fails_the_group_and_every_other_task_still_runs(self):
        tasks = [python("bad", "import sys; print('to stdout'); print('to stderr', file=sys.stderr); sys.exit(3)"),
                 python("good", "print('quiet when passing')")]
        code, text = self.go(tasks, 1)
        self.assertEqual(code, 1)
        self.assertRegex(text, r"(?m)^FAIL \[\d+\.\ds\] bad: exit code 3$")
        self.assertRegex(text, r"(?m)^PASS \[\d+\.\ds\] good$")
        self.assertIn("to stdout\n", text)
        self.assertIn("to stderr\n", text)
        self.assertNotIn("quiet when passing", text)
        self.assertIn("1 of 2 tasks passed", text)

    def test_hosted_log_keeps_the_output_of_passing_tasks(self):
        code, text = self.go([python("good", "import sys; sys.stdout.buffer.write(b'caf\\xc3\\xa9')")], GITHUB_ACTIONS="true")
        self.assertEqual(code, 0)
        self.assertRegex(text, r"::group::PASS \[\d+\.\ds\] good\ncafé\n::endgroup::\n")

    def test_a_program_that_cannot_start_fails(self):
        code, text = self.go([{"name": "gone", "run": ["arx-no-such-program"]}])
        self.assertEqual(code, 1)
        self.assertIn("gone: could not start", text)

    def test_a_unittest_task_without_tests_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "test_one.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test_x(self): pass\n")
            discover = [sys.executable, "-I", "-B", "-m", "unittest", "discover", "-s", folder, "-p"]
            self.assertEqual(self.go([{"name": "one", "run": [*discover, "test_*.py"]}])[0], 0)
            self.assertEqual(self.go([{"name": "none", "run": [*discover, "nothing_*.py"]}])[0], 1)
        # Python before 3.12 exits 0 there, so the count itself decides too.
        code, text = self.go([{"name": "zero", "run": [sys.executable, "-c", "print('Ran 0 tests in 0.0s')", "unittest"]}])
        self.assertEqual(code, 1)
        self.assertIn("zero: no tests ran", text)

    @unittest.skipUnless(runner.shutil.which("pwsh"), "needs PowerShell 7")
    def test_pwsh_tasks_fail_like_an_actions_step(self):
        native = f"& '{sys.executable}' -c 'raise SystemExit(%d)'"
        for script, expected in (("Write-Output ok", 0), (native % 0, 0), ("throw 'no'", 1), ("Get-Item ./arx-none; 'on'", 1),
                                 (native % 5, 1)):
            with self.subTest(script):
                self.assertEqual(self.go([{"name": "ps", "pwsh": script}])[0], expected)


class Manifest(unittest.TestCase):
    TASK = {"name": "a", "run": ["x"]}

    def refuse(self, tasks, groups, why):
        with self.assertRaisesRegex(ValueError, why):
            runner.load(json.dumps({"tasks": tasks, "groups": groups}))

    def test_anything_that_could_drop_a_task_is_refused(self):
        self.assertEqual(runner.load(json.dumps({"tasks": {"a": self.TASK}, "groups": {"g": ["a"]}})), {"g": [self.TASK]})
        self.refuse({"a": self.TASK}, {"g": []}, "group g")
        self.refuse({"a": self.TASK}, {"g": ["a", "a"]}, "group g")
        self.refuse({"a": self.TASK}, {"g": ["a", "b"]}, "group g")
        self.refuse({"a": self.TASK, "b": self.TASK}, {"g": ["a"]}, "in no group: .'b'")
        for bad in ({"name": "a"}, {"run": ["x"]}, {**self.TASK, "pwsh": "x"}, {**self.TASK, "skip": True},
                    {**self.TASK, "run": []}, {**self.TASK, "run": "x"}, {**self.TASK, "temp": "/tmp"}):
            self.refuse({"a": bad}, {"g": ["a"]}, "task a")
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            runner.load('{"tasks": {"a": {"name": "a", "run": ["x"]}, "a": {"name": "b", "run": ["y"]}}, "groups": {"g": ["a"]}}')

    def test_every_suite_of_the_real_manifest_exists(self):
        groups = runner.load(runner.MANIFEST.read_text("utf-8"))
        self.assertEqual({group: len(tasks) for group, tasks in groups.items()},
                         {"rust-linux": 14, "rust-windows": 14, "ui-windows": 7})
        for task in (task for tasks in groups.values() for task in tasks):
            with self.subTest(task["name"]):
                if "pwsh" in task:
                    self.assertTrue((runner.ROOT / task["pwsh"].split()[0]).is_file())
                    continue
                argv = task["run"]
                pattern = argv[argv.index("-p") + 1] if "-p" in argv else "test*.py"
                self.assertTrue(list((runner.ROOT / argv[argv.index("-s") + 1]).glob(pattern)))

    def test_unknown_group_and_job_counts_are_refused(self):
        for argv in ([], ["none"], ["ui-windows", "--jobs", "0"]):
            with self.subTest(argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
                runner.main(argv)
            self.assertEqual(refused.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
