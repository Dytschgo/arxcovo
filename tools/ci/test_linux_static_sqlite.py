"""Local contract tests without network access, compilers or a hosted run."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
WORKFLOW = (HERE.parents[1] / ".github/workflows/linux-static-sqlite.yml").read_text(encoding="utf-8")
STAGE = runpy.run_path(str(HERE / "linux-static-sqlite.py"))
GLOBALS = STAGE["run_job"].__globals__


class WorkflowContract(unittest.TestCase):
    def test_trigger_and_checkout_scope(self):
        triggers = WORKFLOW.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  (\w+):", triggers, re.MULTILINE),
                         ["pull_request", "push", "workflow_dispatch"])
        for prefix in ("branches: [main]", ".github/workflows/linux-static-sqlite.yml",
                       "tools/ci/linux-static-sqlite.py", "scripts/run-static-sqlite.py",
                       "crates/arxd/src/store/static_sqlite_tests.rs"):
            self.assertEqual(triggers.count(prefix), 2)
        self.assertIn("\npermissions:\n  contents: read\n", WORKFLOW)
        job = WORKFLOW.split("\njobs:\n", 1)[1].split("\n    steps:", 1)[0]
        for guard in (
            "github.repository == 'Dytschgo/arxcovo'", "github.event.repository.private == false",
            "github.event.pull_request.base.repo.full_name == github.repository",
            "github.event.pull_request.head.repo.full_name == github.repository",
            "github.base_ref == 'main'", "github.head_ref == 'test/linux-static-sqlite-hosted'",
            "github.head_ref == 'test/linux-static-sqlite-exclusion'",
            "github.event_name == 'push' || github.event_name == 'workflow_dispatch'",
            "github.ref == 'refs/heads/main'", "runs-on: ubuntu-latest", "timeout-minutes: 15",
        ):
            self.assertIn(guard, job)
        self.assertEqual(re.findall(r"^\s+uses: (\S+)", WORKFLOW, re.MULTILINE),
                         ["actions/checkout@11d5960a326750d5838078e36cf38b85af677262"])
        self.assertIn("ref: ${{ github.sha }}", WORKFLOW)
        self.assertIn("persist-credentials: false", WORKFLOW)
        self.assertIn("run: /usr/bin/python3 -I -B -S tools/ci/linux-static-sqlite.py", WORKFLOW)
        self.assertNotIn("secrets.", WORKFLOW)

    def test_admission_refuses_loader_values_and_nonexact_refs(self):
        script = re.search(r"<<'PY'\n(.*?)\n          PY", WORKFLOW, re.DOTALL)[1]
        admission = compile(textwrap.dedent(script), "<workflow admission>", "exec")
        pr = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/pull/9/merge",
              "GITHUB_BASE_REF": "main", "GITHUB_HEAD_REF": "test/linux-static-sqlite-hosted"}
        main = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main"}
        exclusion = dict(pr, GITHUB_HEAD_REF="test/linux-static-sqlite-exclusion")
        cases = ((pr, None), (exclusion, None), (main, None),
                 (dict(main, GITHUB_EVENT_NAME="push"), None),
                 (dict(exclusion, GITHUB_HEAD_REF="test/linux-static-sqlite-exclusion-more"),
                  "pull request ref refused"),
                 (dict(exclusion, GITHUB_HEAD_REF=exclusion["GITHUB_HEAD_REF"].upper()),
                  "pull request ref refused"),
                 (dict(pr, GITHUB_REF="refs/pull/9/head"), "pull request ref refused"),
                 (dict(pr, GITHUB_HEAD_REF=pr["GITHUB_HEAD_REF"].upper()), "pull request ref refused"),
                 (dict(main, GITHUB_REF="refs/heads/Main"), "main ref required"),
                 (dict(main, ld_preload=""), "inherited loader override refused"),
                 (dict(main, LD_LIBRARY_PATH="private"), "inherited loader override refused"),
                 (dict(main, DYLD_INSERT_LIBRARIES=""), "inherited loader override refused"))
        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as work:
            clock = Path(work) / "clock"
            for env, error in cases:
                with (self.subTest(env=env),
                      patch.object(os, "environ", dict(env, GITHUB_ENV=str(clock))),
                      contextlib.redirect_stdout(io.StringIO())):
                    if error is None:
                        exec(admission, {})
                    else:
                        with self.assertRaisesRegex(SystemExit, error):
                            exec(admission, {})
            for line in clock.read_text(encoding="ascii").splitlines():
                self.assertRegex(line, r"^ARX_HOSTED_START_NS=[1-9][0-9]+$")


class StagingContract(unittest.TestCase):
    def test_environment_uses_private_dirs_and_ignores_inherited_build_settings(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as work:
            root = Path(work)
            with patch.dict(os.environ, {"CARGO_HOME": "inherited", "LD_LIBRARY_PATH": "inherited",
                                         "RUSTFLAGS": "inherited", "CARGO_REGISTRIES_PRIVATE_TOKEN": "inherited"}):
                env = STAGE["clean_environment"](root)
            self.assertEqual(env["PATH"], "/usr/bin:/bin")
            self.assertEqual(env["TEMP"], env["TMP"])
            self.assertEqual(env["TMPDIR"], env["TMP"])
            for key in ("HOME", "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "XDG_CACHE_HOME", "TMP"):
                path = Path(env[key])
                self.assertEqual(path.parent, root)
                self.assertTrue(path.is_dir())
            self.assertTrue({"LD_LIBRARY_PATH", "RUSTFLAGS", "CARGO_REGISTRIES_PRIVATE_TOKEN"}.isdisjoint(env))

    def test_download_falls_back_only_to_pinned_origins_and_enforces_size_and_hash(self):
        payload = b"fixture"
        correct = hashlib.sha256(payload).hexdigest()
        relative = STAGE["HEADERS"][0][1]

        def transfer(argv, *_args, **_kwargs):
            argv[-2].write_bytes(payload)
            return 22 if "snapshot.ubuntu.com" in argv[-1] else 0

        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as work:
            path = Path(work) / "fixture.deb"
            with (patch.dict(GLOBALS, run=Mock(side_effect=transfer)),
                  patch.object(GLOBALS["time"], "monotonic_ns", return_value=0),
                  patch.object(GLOBALS["time"], "sleep")):
                STAGE["download_header"](relative, path, len(payload), correct, {}, 1)
                urls = [call.args[0][-1] for call in GLOBALS["run"].call_args_list]
                self.assertEqual(urls, [
                    f"https://snapshot.ubuntu.com/ubuntu/20261129T000000Z/{relative}",
                    f"https://archive.ubuntu.com/ubuntu/{relative}",
                ])
                for size, sha in ((len(payload) - 1, correct), (len(payload), "0" * 64)):
                    GLOBALS["run"].reset_mock()
                    with self.assertRaises(ValueError):
                        STAGE["download_header"](relative, path, size, sha, {}, 1)
                    self.assertEqual(GLOBALS["run"].call_count, 2)
                    self.assertFalse(path.exists())

    def test_retries_are_bounded_and_discard_partial_files(self):
        def fail(argv, env, cwd, deadline, *, check):
            self.assertFalse(argv[-2].exists())
            argv[-2].write_bytes(b"partial")
            self.assertEqual(deadline, 10_000_000_000)
            return 28

        with (tempfile.TemporaryDirectory() as work,
              patch.dict(GLOBALS, run=Mock(side_effect=fail)),
              patch.object(GLOBALS["time"], "monotonic_ns", return_value=0),
              patch.object(GLOBALS["time"], "sleep") as sleep):
            path = Path(work) / "fixture.deb"
            with self.assertRaises(ValueError):
                STAGE["download_header"]("file", path, 7, "0"*64, {}, 10_000_000_000)
            self.assertFalse(path.exists())
            self.assertEqual([c.args[0][-1] for c in GLOBALS["run"].call_args_list],
                             [url + "/file" for url in (*STAGE["UBUNTU"], STAGE["UBUNTU"][0])])
            self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2])

    def test_backoff_cannot_start_a_transfer_past_deadline(self):
        with (tempfile.TemporaryDirectory() as work,
              patch.object(GLOBALS["time"], "monotonic_ns", side_effect=[0, 0, 750_000_000, 10**9]),
              patch.object(GLOBALS["time"], "sleep") as sleep,
              patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 28)) as run):
            with self.assertRaises(TimeoutError):
                STAGE["download_header"]("file", Path(work) / "fixture.deb", 7, "0"*64, {}, 10**9)
            sleep.assert_called_once_with(0.25)
            run.assert_called_once()

    def test_stage_command_spends_only_remaining_time_and_hides_tool_output(self):
        deadline = STAGE["BUDGET_NS"]
        result = subprocess.CompletedProcess(["fixture"], 0)
        with (patch.object(GLOBALS["time"], "monotonic_ns", side_effect=[
                 deadline - 3_000_000_000, deadline - 1, deadline]),
              patch.object(subprocess, "run", return_value=result) as launch):
            self.assertEqual(STAGE["run"](["fixture"], {}, HERE, deadline), 0)
            with self.assertRaises(TimeoutError):
                STAGE["run"](["fixture"], {}, HERE, deadline)
        launch.assert_called_once()
        self.assertEqual(launch.call_args.args[0],
                         ["/usr/bin/timeout", "--signal=KILL", "3.000000000s", "fixture"])
        self.assertEqual(launch.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(launch.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_exact_source_preflight_fetch_and_verifier_order(self):
        sha = "a" * 40
        with (tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as temp,
              patch.object(os, "umask"),
              patch.object(os, "getuid", return_value=1000, create=True),
              patch.object(Path, "stat", autospec=True) as stat_result,
              patch.dict(GLOBALS, check_host=Mock(), gcc_include=Mock(),
                         stage_headers=Mock(return_value=Path(temp) / "bin"),
                         run=Mock(return_value="b" * 40)),
              contextlib.redirect_stdout(io.StringIO()) as output):
            real_stat = os.stat
            stat_result.side_effect = lambda path, **kwargs: (
                SimpleNamespace(st_mode=0o40700, st_uid=1000) if path == Path(temp)
                else real_stat(path, **kwargs))
            invoke = GLOBALS["run"]
            caller = {"RUNNER_TEMP": temp, "GITHUB_SHA": sha}
            self.assertEqual(STAGE["run_job"](GLOBALS["time"].monotonic_ns(), caller), 1)
            invoke.assert_called_once()
            self.assertRegex(output.getvalue(), r"phase source elapsed_ms \d+ status failed")

            invoke.reset_mock()
            invoke.return_value = sha
            self.assertEqual(STAGE["run_job"](GLOBALS["time"].monotonic_ns(), caller), 0)
            _, rust, preflight, fetch, verifier = invoke.call_args_list
            self.assertEqual(rust.args[0][1:],
                             ["toolchain", "install", STAGE["TOOLCHAIN"], "--profile", "minimal",
                              "--target", STAGE["TARGET"], "--no-self-update"])
            self.assertEqual(preflight.args[0][3:],
                             ["scripts/check-bound-sqlite.py", "--check-loader-env", "--static-run"])
            self.assertEqual(fetch.args[0][1:], ["fetch", "--locked", "--target", STAGE["TARGET"]])
            self.assertEqual(verifier.args[0][1:5],
                             ["-I", "-B", "scripts/run-static-sqlite.py", "--scratch"])
            self.assertTrue(verifier.kwargs["publish"])


class ReporterContract(unittest.TestCase):
    """The final status line names the phase that stopped the job and why."""
    SHA = "a" * 40
    START = 10 ** 12
    STEP_NS = 1_500_000_000
    # Phase of each staged command when the host and header helpers are faked.
    CALL_PHASES = ("source", "rust", "preflight", "locked-fetch", "static-verifier")
    STARTS = (("runner", 0), ("source", 0), ("headers", 1), ("rust", 1), ("preflight", 2),
              ("locked-fetch", 3), ("static-verifier", 4))
    # GNU timeout --signal=KILL exits 128 + SIGKILL when it kills the command at the deadline.
    KILLED = 137
    # Stand-in archive for both pinned header packages when the real header staging runs.
    PAYLOAD = b"fixture header archive"
    # Commands the real header staging issues after the source check (call 0).
    HEADER_CALLS = ("musl download", "musl extract", "uapi download", "uapi extract",
                    "syntax check")
    WORK_DIRS = {"tmp", "home", "cargo", "target", "rustup", "cache"}

    def job(self, outcome=lambda index: None, *, start=None, check_host=None, drop=(),
            headers=False):
        """Run the job with every command faked; outcome(index) may fail or expire a command.

        With headers=True the real header staging runs against fixture archives pinned to
        PAYLOAD. self.tree then holds the job tree's relative paths, or None if the job left
        anything else in RUNNER_TEMP.
        """
        clock = SimpleNamespace(now=self.START)
        calls = []

        def launch(argv, **kwargs):
            calls.append((argv, kwargs))
            clock.now += self.STEP_NS
            effect = outcome(len(calls) - 1)
            code = {"failed": 1, "killed": self.KILLED}.get(effect, 0)
            if effect in ("deadline", "killed"):
                clock.now = self.START + STAGE["BUDGET_NS"]
            else:
                command = argv[3:]
                if "--output" in command:
                    # curl --fail can leave a partial file behind on a refused transfer.
                    data = self.PAYLOAD + (b"!" if effect == "corrupt" else b"")
                    command[command.index("--output") + 1].write_bytes(data)
                elif command[:2] == ["/usr/bin/dpkg-deb", "--extract"] and code == 0:
                    for triple in ("x86_64-linux-musl", "x86_64-linux-gnu"):
                        (command[3] / "usr/include" / triple).mkdir(parents=True)
            stdout = self.SHA.encode("ascii") if kwargs["stdout"] == subprocess.PIPE else None
            return subprocess.CompletedProcess(argv, code, stdout)

        with (tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as temp,
              tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as include,
              patch.object(os, "umask"),
              patch.object(os, "getuid", return_value=1000, create=True),
              patch.object(Path, "stat", autospec=True) as stat_result,
              patch.object(GLOBALS["time"], "monotonic_ns", side_effect=lambda: clock.now),
              patch.object(subprocess, "run", side_effect=launch),
              patch.dict(GLOBALS, check_host=check_host or Mock(),
                         **self.header_helpers(temp, include, headers)),
              contextlib.redirect_stdout(io.StringIO()) as output):
            real_stat = os.stat
            stat_result.side_effect = lambda path, **kwargs: (
                SimpleNamespace(st_mode=0o40700, st_uid=1000) if path == Path(temp)
                else real_stat(path, **kwargs))
            caller = {"RUNNER_TEMP": temp, "GITHUB_SHA": self.SHA}
            for key in drop:
                del caller[key]
            code = STAGE["run_job"](self.START if start is None else start, caller)
            self.tree = self.job_tree(Path(temp))
        return code, output.getvalue().splitlines(), calls

    def header_helpers(self, temp, include, headers):
        if not headers:
            return {"gcc_include": Mock(), "stage_headers": Mock(return_value=Path(temp) / "bin")}
        pin = hashlib.sha256(self.PAYLOAD).hexdigest()
        return {"gcc_include": Mock(return_value=Path(include).resolve(strict=True)),
                "stage_headers": STAGE["stage_headers"],
                "HEADERS": tuple((name, relative, len(self.PAYLOAD), pin)
                                 for name, relative, _, _ in STAGE["HEADERS"])}

    @staticmethod
    def job_tree(temp):
        entries = os.listdir(temp)
        if len(entries) != 1 or not entries[0].startswith("arx-static-sqlite-"):
            return None
        work = temp / entries[0]
        return {(Path(root) / name).relative_to(work).as_posix()
                for root, dirs, files in os.walk(work) for name in dirs + files}

    def assert_no_raw_output(self, calls):
        """Only the verifier may publish stdout; no staged command reaches the log otherwise."""
        for argv, kwargs in calls:
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL, argv)
            if "scripts/run-static-sqlite.py" not in argv:
                self.assertIn(kwargs["stdout"], (subprocess.DEVNULL, subprocess.PIPE), argv)

    def started(self, through):
        """Start lines up to and including the phase that issues command `through`."""
        lines = []
        for phase, done in self.STARTS:
            if done > through:
                break
            lines.append(f"phase {phase} elapsed_ms {done * self.STEP_NS // 1_000_000} status start")
        return lines

    def test_success_reports_ok_after_the_verifier_only(self):
        code, lines, calls = self.job()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), len(self.CALL_PHASES))
        self.assertEqual(lines, self.started(4) + ["phase static-verifier elapsed_ms 7500 status ok"])

    def test_failed_command_reports_its_phase_and_stops_the_job(self):
        for index, phase in enumerate(self.CALL_PHASES):
            with self.subTest(phase=phase):
                code, lines, calls = self.job(lambda call: "failed" if call == index else None)
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), index + 1)
                elapsed = (index + 1) * self.STEP_NS // 1_000_000
                self.assertEqual(lines, self.started(index) +
                                 [f"phase {phase} elapsed_ms {elapsed} status failed"])

    def test_deadline_during_a_command_reports_deadline_not_failure(self):
        budget_ms = STAGE["BUDGET_NS"] // 1_000_000
        for index, phase in enumerate(self.CALL_PHASES):
            with self.subTest(phase=phase):
                code, lines, calls = self.job(lambda call: "deadline" if call == index else None)
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), index + 1)
                self.assertEqual(lines, self.started(index) +
                                 [f"phase {phase} elapsed_ms {budget_ms} status deadline"])

    def test_command_killed_at_the_deadline_reports_deadline_not_its_exit_code(self):
        budget_ms = STAGE["BUDGET_NS"] // 1_000_000
        for index, phase in enumerate(self.CALL_PHASES):
            with self.subTest(phase=phase):
                code, lines, calls = self.job(lambda call: "killed" if call == index else None)
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), index + 1)
                self.assertEqual(lines, self.started(index) +
                                 [f"phase {phase} elapsed_ms {budget_ms} status deadline"])
                self.assert_no_raw_output(calls)
                # Nothing escapes the job tree; only the verifier phase creates its scratch.
                self.assertEqual(self.tree, self.WORK_DIRS | (
                    {"verify"} if phase == "static-verifier" else set()))

    def headers_lines(self, elapsed_ms, result):
        return ["phase runner elapsed_ms 0 status start", "phase source elapsed_ms 0 status start",
                f"phase headers elapsed_ms {self.STEP_NS // 1_000_000} status start",
                f"phase headers elapsed_ms {elapsed_ms} status {result}"]

    def test_headers_failure_reports_headers_and_stages_nothing_past_the_refusal(self):
        musl_url = STAGE["HEADERS"][0][1]
        musl, uapi = (Path(relative).name for _, relative, _, _ in STAGE["HEADERS"])

        def extracted(name):
            return {name, f"{name}/usr", f"{name}/usr/include",
                    f"{name}/usr/include/x86_64-linux-musl", f"{name}/usr/include/x86_64-linux-gnu"}

        staged = (self.WORK_DIRS | {musl, uapi, "bin", "bin/musl-gcc", "headers.c"}
                  | extracted("musl") | extracted("uapi"))
        # The fixture stages real headers when no command fails, so each refusal below is live.
        code, lines, calls = self.job(headers=True)
        self.assertEqual((code, len(calls), lines[-1]),
                         (0, 1 + len(self.HEADER_CALLS) + 4,
                          "phase static-verifier elapsed_ms 15000 status ok"))
        self.assertEqual(self.tree, staged | {"verify"})

        cases = (
            ("both origins refuse", {1: "failed", 2: "failed", 3: "failed"}, 4, self.WORK_DIRS),
            # A pinned size or digest mismatch never falls back to the second origin, and the
            # refused archive is not extracted.
            ("pinned size mismatch", {1: "corrupt"}, 2, self.WORK_DIRS),
            ("extract", {2: "failed"}, 3, self.WORK_DIRS | {musl, "musl"}),
            ("syntax check", {5: "failed"}, 6, staged),
        )
        for name, effects, count, tree in cases:
            with self.subTest(case=name), patch.object(GLOBALS["time"], "sleep"):
                code, lines, calls = self.job(effects.get, headers=True)
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), count)
                self.assertEqual(lines, self.headers_lines(count * self.STEP_NS // 1_000_000,
                                                           "failed"))
                self.assert_no_raw_output(calls)
                self.assertEqual(self.tree, tree)
                if name == "both origins refuse":
                    self.assertEqual([argv[-1] for argv, _ in calls[1:]], [
                        f"https://snapshot.ubuntu.com/ubuntu/20261129T000000Z/{musl_url}",
                        f"https://archive.ubuntu.com/ubuntu/{musl_url}",
                        f"https://snapshot.ubuntu.com/ubuntu/20261129T000000Z/{musl_url}"])

    def test_deadline_during_header_staging_reports_headers_deadline(self):
        budget_ms = STAGE["BUDGET_NS"] // 1_000_000
        for index, step in enumerate(self.HEADER_CALLS, start=1):
            with self.subTest(step=step):
                code, lines, calls = self.job(lambda call: "killed" if call == index else None,
                                              headers=True)
                self.assertEqual(code, 1)
                # A killed download is not retried at the fallback origin.
                self.assertEqual(len(calls), index + 1)
                self.assertEqual(lines, self.headers_lines(budget_ms, "deadline"))
                self.assert_no_raw_output(calls)
                # The wrapper exists only once the syntax check starts; no phase after headers ran.
                self.assertIsNotNone(self.tree)
                self.assertEqual("bin/musl-gcc" in self.tree, index == 5)
                self.assertNotIn("verify", self.tree)

    def test_clock_outside_the_budget_reports_deadline_before_any_host_check(self):
        budget = STAGE["BUDGET_NS"]
        for start, elapsed in ((self.START - budget, budget // 1_000_000),
                               (self.START + 1, -1)):
            with self.subTest(start=start):
                host = Mock()
                code, lines, calls = self.job(start=start, check_host=host)
                self.assertEqual(code, 1)
                self.assertEqual(calls, [])
                host.assert_not_called()
                self.assertEqual(lines, [f"phase runner elapsed_ms {elapsed} status start",
                                         f"phase runner elapsed_ms {elapsed} status deadline"])

    def test_host_refusal_and_missing_caller_values_report_failed(self):
        cases = (("runner", Mock(side_effect=ValueError), ()),
                 ("runner", None, ("RUNNER_TEMP",)),
                 ("source", None, ("GITHUB_SHA",)))
        for phase, host, drop in cases:
            with self.subTest(phase=phase, drop=drop):
                code, lines, calls = self.job(check_host=host, drop=drop)
                self.assertEqual(code, 1)
                self.assertEqual(calls, [])
                self.assertEqual(lines[-1], f"phase {phase} elapsed_ms 0 status failed")
                self.assertNotIn("status ok", "\n".join(lines))

    def test_unusable_start_clock_is_refused_without_running_the_job(self):
        script = str(HERE / "linux-static-sqlite.py")
        for raw in (None, "", "0", "012", "-5", " 5", "5\n", "1" * 21, "1e9", "abc"):
            with (self.subTest(raw=raw), patch.dict(os.environ),
                  patch.object(os, "umask") as umask):
                os.environ.pop("ARX_HOSTED_START_NS", None)
                if raw is not None:
                    os.environ["ARX_HOSTED_START_NS"] = raw
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(script, run_name="__main__")
                self.assertEqual(stop.exception.code,
                                 "phase runner elapsed_ms unavailable status clock-refused")
                umask.assert_not_called()
