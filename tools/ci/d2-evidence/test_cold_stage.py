"""Synthetic staging tests. All subprocess and transport boundaries are mocked."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("cold_stage", Path(__file__).with_name("cold_stage.py"))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def synthetic_manifest():
    pkg = {"rustc": {"git_commit_hash": cs.COMMIT},
           "cargo": {"version": "0.96.0 (f2d3ce0bd 2026-03-21)"}}
    for (name, triple), pin in cs.XZ.items():
        pkg.setdefault(name, {}).setdefault("target", {})[triple] = {
            "available": True, "xz_hash": pin,
            "xz_url": f"{cs.DIST}2026-04-16/{name}-1.95.0-{triple}.tar.xz"}
    return {"manifest-version": "2", "date": cs.DATE, "pkg": pkg}


def make_file(path, data=b"fixture"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class Offline(unittest.TestCase):
    def setUp(self):
        self.process = self.enterContext(patch.object(cs.subprocess, "run",
                                                       side_effect=AssertionError("process")))
        self.transport = self.enterContext(patch.object(cs.urllib.request, "build_opener",
                                                         side_effect=AssertionError("transport")))
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.end = time.monotonic_ns() + 600_000_000_000
        self.hashes = {}
        self.env = cs.initial_env(self.work, self.end)

    def test_workspace(self):
        for name in ("relative", "/tmp/name extra", "/tmp/a:b", "/tmp/x\n", "/tmp/x;$"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                cs.work_directory(name)
        directory = Mock()
        directory.resolve.return_value = "/tmp/job"
        directory.iterdir.return_value = []
        info = directory.lstat.return_value
        info.st_uid = 1001
        info.st_mode = stat.S_IFDIR | 0o700
        with patch.object(cs, "Path", return_value=directory) as constructor, \
                patch.object(cs.os, "geteuid", create=True, return_value=1001):
            constructor.side_effect = lambda x: directory if x != "/" else "/"
            self.assertIs(cs.work_directory("/tmp/job"), directory)
            for attr, bad in (("st_mode", stat.S_IFDIR | 0o755), ("st_uid", 10),
                              ("st_mode", stat.S_IFLNK | 0o700)):
                with patch.object(info, attr, bad), self.assertRaises(ValueError):
                    cs.work_directory("/tmp/job")
            directory.iterdir.return_value = ["stale"]
            with self.assertRaises(ValueError):
                cs.work_directory("/tmp/job")
            directory.iterdir.return_value = []
            with self.assertRaises(ValueError):
                cs.work_directory("/tmp/alias")

    def test_shared_deadline(self):
        with patch.object(cs.time, "monotonic_ns", return_value=100):
            for deadline in (100, 99, 780_000_000_101):
                with self.assertRaises((TimeoutError, ValueError)):
                    cs.run(["synthetic"], self.env, self.work, deadline)
            self.process.assert_not_called()
        self.process.side_effect = None
        with patch.object(cs.time, "monotonic_ns", side_effect=[100, 102]):
            with self.assertRaises(TimeoutError):
                cs.run(["synthetic"], self.env, self.work, 102)
        self.assertEqual(self.process.call_args.kwargs["timeout"], 2e-9)
        self.assertIs(self.process.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_stock_compiler_hash_drift(self):
        release = {"ID": "ubuntu", "VERSION_CODENAME": "resolute",
                   "PRETTY_NAME": "Ubuntu 26.04.1 LTS"}
        fake = make_file(self.work / "compiler")
        with contextlib.ExitStack() as stack:
            for name in ("getuid", "getgid", "geteuid", "getegid"):
                stack.enter_context(patch.object(cs.os, name, return_value=1001, create=True))
            stack.enter_context(patch.object(cs.sys, "platform", "linux"))
            stack.enter_context(patch.object(cs.platform, "machine", return_value="x86_64"))
            stack.enter_context(patch.object(cs.platform, "freedesktop_os_release",
                                             return_value=release))
            stack.enter_context(patch.object(cs, "STOCK", {str(fake): cs.STOCK[cs.GCC]}))
            with self.assertRaises(ValueError):
                cs.stock(self.work, self.env, self.end, self.hashes)
        self.process.assert_not_called()

    def fake_apt(self, argv, env, cwd, deadline):
        self.assertEqual(deadline, self.end)
        if argv[0] == "/usr/bin/apt-get":
            self.assertTrue(Path(env["APT_CONFIG"]).is_relative_to(self.work))
            if "update" in argv:
                self.assertIn("--error-on=any", argv)
                config = Path(env["APT_CONFIG"]).read_text()
                self.assertIn('Dir::Etc::parts "empty"', config)
                self.assertIn('Dir::State::status "', config)
                source = (cwd / "release.list").read_text()
                self.assertIn("signed-by=" + cs.KEYRING, source)
                self.assertNotIn("trusted=yes", source)
                self.assertTrue(source.endswith(" resolute main universe\n"))
                make_file(cwd / "lists/test_dists_resolute_InRelease", self.release)
            else:
                self.assertEqual(argv[1:], ["download", "musl-dev:amd64=1.2.5-3build1",
                                            "linux-libc-dev:amd64=7.0.0-14.14"])
                for name, version, _, _ in cs.DEBS:
                    make_file(cwd / f"{name}_{version}_amd64.deb", self.payloads[name])
            return
        self.assertEqual(argv[:2], ["/usr/bin/dpkg-deb", "--extract"])
        self.assertNotIn("APT_CONFIG", env)
        dest = Path(argv[3])
        self.assertTrue(dest.is_dir() and not any(dest.iterdir()))
        base = dest / "usr/include"
        if dest.name == "musl-dev":
            make_file(base / "x86_64-linux-musl/stdio.h")
            make_file(base / "x86_64-linux-musl/bits/alltypes.h")
        else:
            make_file(base / cs.TRIPLE / "asm/unistd.h")
            make_file(base / "linux/version.h")
            make_file(base / "asm-generic/errno.h")

    def apt_fixtures(self):
        self.release = bytes(135549)
        self.payloads = {name: name.encode() for name, *_ in cs.DEBS}
        rows = [(name, ver, len(data), digest(data)) for name, ver, *_ in cs.DEBS
                for data in [self.payloads[name]]]
        self.enterContext(patch.object(cs, "RELEASE", digest(self.release)))
        self.enterContext(patch.object(cs, "DEBS", rows))
        return self.enterContext(patch.object(cs, "run", side_effect=self.fake_apt))

    def test_headers(self):
        calls = self.apt_fixtures()
        cs.headers(self.work, self.env, self.end, self.hashes)
        self.assertEqual(calls.call_count, 4)
        self.assertEqual(self.env["AR_x86_64_unknown_linux_musl"], "/usr/bin/x86_64-linux-gnu-ar")
        m = self.work / "musl-dev/usr/include/x86_64-linux-musl"
        u = self.work / "linux-libc-dev/usr/include"
        self.assertEqual(self.env["CC_x86_64_unknown_linux_musl"],
                         f"{cs.GCC} -mmusl -nostdinc -isystem {m} -isystem {cs.G} "
                         f"-isystem {u / cs.TRIPLE} -isystem {u}")
        self.assertEqual(set(self.hashes), {"InRelease", "musl-dev", "linux-libc-dev"})

    def test_release_drift_prevents_download(self):
        calls = self.apt_fixtures()
        self.release = b"x" + self.release[1:]
        with self.assertRaises(ValueError):
            cs.headers(self.work, self.env, self.end, self.hashes)
        self.assertEqual(calls.call_count, 1)

    def test_second_digest_blocks_both_extractions(self):
        calls = self.apt_fixtures()
        self.payloads["linux-libc-dev"] = b"x" * len(b"linux-libc-dev")
        with self.assertRaises(ValueError):
            cs.headers(self.work, self.env, self.end, self.hashes)
        self.assertEqual(calls.call_count, 2)
        self.assertFalse((self.work / "musl-dev").exists())

    def test_short_first_package(self):
        calls = self.apt_fixtures()
        self.payloads["musl-dev"] = b"m"
        with self.assertRaises(ValueError):
            cs.headers(self.work, self.env, self.end, self.hashes)
        self.assertEqual(calls.call_count, 2)

    def test_manifest_drift(self):
        doc = synthetic_manifest()
        self.assertEqual(len(cs.components(doc)), 4)
        for (name, triple) in cs.XZ:
            for field in ("available", "xz_hash", "xz_url"):
                bad = copy.deepcopy(doc)
                bad["pkg"][name]["target"][triple][field] = "drift"
                with self.subTest(name=name, triple=triple, field=field), self.assertRaises(ValueError):
                    cs.components(bad)
        doc["pkg"]["rustc"]["git_commit_hash"] = "other"
        with self.assertRaises(ValueError):
            cs.components(doc)

    def test_download_bounds_hash_and_redirect(self):
        self.transport.side_effect = None
        self.enterContext(patch.object(cs, "signal", Mock()))
        url = cs.DIST + cs.CHANNEL
        for i, (data, actual, ok) in enumerate(((b"abc", url, True), (b"abc!", url, False),
                                               (b"ab", url, False), (b"xyz", url, False),
                                               (b"abc", url + "x", False))):
            response = io.BytesIO(data)
            response.status = 200
            response.geturl = lambda: actual
            self.transport.return_value.open.return_value = response
            with self.subTest(i=i), (contextlib.nullcontext() if ok else self.assertRaises(ValueError)):
                result = cs.download(cs.CHANNEL, self.work / str(i), digest(b"abc"), self.end, size=3)
                self.assertEqual(result, digest(b"abc"))
        with self.assertRaises(ValueError):
            cs.NoRedirect().redirect_request(None)

    def rust_fixtures(self):
        self.downloaded = []

        def fake_get(relative, dst, pin, deadline, **kwargs):
            self.assertEqual(deadline, self.end)
            self.assertEqual(dst, self.work / "mirror/dist" / relative)
            self.downloaded.append(relative)
            make_file(dst)
            return pin

        self.enterContext(patch.object(cs.tomllib, "load", return_value=synthetic_manifest()))
        self.enterContext(patch.object(cs, "download", side_effect=fake_get))
        return self.enterContext(patch.object(cs, "run", side_effect=self.fake_rust))

    def fake_rust(self, argv, env, cwd, deadline, **kwargs):
        self.assertEqual(deadline, self.end)
        root = self.work / "rustup/toolchains" / cs.TOOLCHAIN
        lib = root / "lib/rustlib"
        if argv[0] == cs.RUSTUP:
            self.assertEqual(argv[1:], ["toolchain", "install", cs.TOOLCHAIN, "--profile",
                                        "minimal", "--target", cs.TARGET, "--no-self-update"])
            self.assertEqual(env["RUSTUP_HOME"], str(self.work / "rustup"))
            self.assertEqual(env["RUSTUP_DIST_SERVER"], (self.work / "mirror").as_uri())
            self.assertEqual(self.downloaded, [cs.CHANNEL, *cs.components(synthetic_manifest())])
            for path in (root / "bin/rustc", root / "bin/cargo", lib / cs.HOST / "bin/rust-lld",
                         lib / cs.HOST / "bin/gcc-ld/ld.lld"):
                make_file(path).chmod(0o700)
            for triple in (cs.HOST, cs.TARGET):
                make_file(lib / triple / "lib/libstd-fake.rlib")
            for name in ("rcrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o",
                         "libc.a", "libunwind.a"):
                make_file(lib / cs.TARGET / "lib/self-contained" / name)
            return
        self.assertEqual(argv[0], str(root / "bin/rustc"))
        if argv[1] == "-vV":
            return f"host: {cs.HOST}\nrelease: 1.95.0\ncommit-hash: {cs.COMMIT}"
        if argv[-1] == "sysroot":
            return str(root)
        return str(lib / argv[2] / "lib")

    def test_private_rust(self):
        calls = self.rust_fixtures()
        cs.rust(self.work, self.env, self.end, self.hashes)
        self.assertEqual(calls.call_count, 5)
        self.assertEqual(self.env["PATH"], str(self.work / "rustup/toolchains" /
                                               cs.TOOLCHAIN / "bin") + ":/usr/bin:/bin")
        self.assertNotIn("RUSTUP_HOME", self.env)
        self.assertIn("libc.a", self.hashes)

    def test_musl_archive_drift_before_rustup(self):
        calls = self.rust_fixtures()
        fake = cs.download.side_effect

        def refuse_target(*args, **kwargs):
            if args[2] == cs.XZ["rust-std", cs.TARGET]:
                raise ValueError
            return fake(*args, **kwargs)

        cs.download.side_effect = refuse_target
        with self.assertRaises(ValueError):
            cs.rust(self.work, self.env, self.end, self.hashes)
        calls.assert_not_called()

    def test_wrong_installed_sysroot(self):
        calls = self.rust_fixtures()
        calls.side_effect = lambda argv, *a, **kw: ("other" if argv[-1] == "sysroot" else
                                                    self.fake_rust(argv, *a, **kw))
        with self.assertRaises(ValueError):
            cs.rust(self.work, self.env, self.end, self.hashes)

    def cli(self, *, failure=None, raw=None):
        work = cs.private(self.work / "job")
        sibling = make_file(self.work / "cold_build.py")
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(cs, "__file__", str(self.work / "cold_stage.py")))
            stack.enter_context(patch.object(cs.sys, "platform", "linux"))
            stack.enter_context(patch.object(cs.os, "geteuid", return_value=1001, create=True))
            stack.enter_context(patch.object(cs.os, "umask"))
            stack.enter_context(patch.dict(os.environ, {"D2_DEADLINE_NS": raw or str(self.end),
                                                         "EXTRA": "sensitive"}, clear=True))
            stack.enter_context(patch.object(cs, "work_directory", return_value=work))
            stack.enter_context(patch.object(cs, "stock"))
            stack.enter_context(patch.object(cs, "headers", side_effect=failure))
            rust = stack.enter_context(patch.object(cs, "rust"))
            run = stack.enter_context(patch.object(cs, "run"))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = cs.main([str(work)])
            self.assertEqual(stderr.getvalue(), "")
            self.assertNotIn("sensitive", stdout.getvalue())
            self.assertNotIn(str(self.work), stdout.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertGreaterEqual(report["stage_ms_with_build"], 0)
            self.assertEqual(status, int(report["failure"] is not None))
            if status:
                rust.assert_not_called()
                run.assert_not_called()
            else:
                run.assert_called_once()
                argv, env, cwd, end = run.call_args.args
                self.assertEqual(argv, ["/usr/bin/python3", "-I", "-B", str(sibling), str(work)])
                self.assertEqual(set(env), {"HOME", "TMPDIR", "CARGO_HOME", "CARGO_TARGET_DIR",
                                            "PATH", "LANG", "LC_ALL", "CARGO_BUILD_JOBS",
                                            "D2_DEADLINE_NS"})
                self.assertEqual(cwd, Path.cwd())
                self.assertEqual(end, self.end)
                self.assertEqual(env["D2_DEADLINE_NS"], str(self.end))
                self.assertTrue(run.call_args.kwargs["build"])
            return report["failure"]

    def test_handoff(self):
        self.assertIsNone(self.cli())

    def test_sanitized_first_failure(self):
        self.assertEqual(self.cli(failure=OSError("sensitive")), "headers")

    def test_invalid_cutoff(self):
        self.assertEqual(self.cli(raw=" +7"), "admission")

    def test_expired_cutoff(self):
        self.assertEqual(self.cli(raw="1"), "deadline")


class WorkflowEvidence(unittest.TestCase):
    """Run the reviewed job snippets with every external command replaced."""

    def setUp(self):
        repo = Path(__file__).resolve().parents[3]
        text = (repo / ".github/workflows/d2-evidence.yml").read_text(encoding="utf8")
        self.steps = json.loads(text)["jobs"]["cold"]["steps"]
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.start = 2_000_000_000_000
        self.env = {"RUNNER_TEMP": str(self.root), "GITHUB_ENV": str(self.root / "env"),
                    "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "ImageVersion": "20261129.15.1"}
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))
        self.enterContext(patch.object(os, "geteuid", return_value=1001, create=True))
        self.enterContext(patch.object(cs.platform, "freedesktop_os_release",
                                       return_value={"PRETTY_NAME": "Ubuntu 26.04.1 LTS"}))
        self.clock = self.enterContext(patch.object(time, "monotonic_ns", return_value=self.start))
        self.run_tool = self.enterContext(patch.object(subprocess, "run", side_effect=AssertionError))

    def snippet(self, index):
        source = self.steps[index]["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
        with patch.dict(os.environ, self.env, clear=True):
            exec(compile(source, "workflow", "exec"), {})

    def read_clock(self):
        line = (self.root / "env").read_text(encoding="ascii").strip()
        self.assertEqual(line, "D2_DEADLINE_NS=" + str(self.start + 780_000_000_000))
        self.env["D2_DEADLINE_NS"] = line.split("=")[1]

    def test_source_inspection_requires_success_before_trusting_stdout(self):
        snippet = self.steps[2]["run"].split("<<'SOURCE'\n", 1)[1].split("\nSOURCE\n", 1)[0]
        code = compile(snippet, "source-inspection", "exec")
        head = "a" * 40
        base = b"6cfe0e469c9a507863ad7f86f1b2606300aec79c"
        paths = [b".github/workflows/d2-evidence.yml", b"scripts/d2-evidence.test.mjs",
                 b"tools/ci/d2-evidence/cold_build.py", b"tools/ci/d2-evidence/cold_stage.py",
                 b"tools/ci/d2-evidence/test_cold_build.py", b"tools/ci/d2-evidence/test_cold_stage.py"]
        answers = {"rev-parse": head.encode() + b"\n", "show": base + b"\n",
                   "diff-tree": b"".join(b"A\0" + p + b"\0" for p in paths),
                   "ls-tree": b"".join(b"100644 blob " + b"c"*40 + b"\t" + p + b"\0" for p in paths),
                   "status": b""}

        def check(fail=None, change=None, extra=None):
            calls = []

            def git(args, **kwargs):
                self.assertEqual(args[0], "/usr/bin/git")
                self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                calls.append(args[1])
                result = (change or {}).get(args[1], answers[args[1]])
                return subprocess.CompletedProcess(args, 1 if args[1] == fail else 0, result)

            self.run_tool.side_effect = git
            with patch.dict(os.environ, {"EVENT_HEAD": head, **(extra or {})}, clear=True):
                if not (fail or change or extra):
                    exec(code, {})
                    self.assertEqual(calls, list(answers))
                    return
                with self.assertRaisesRegex(SystemExit, "^source or environment refused$"):
                    exec(code, {})
                if extra:
                    self.assertEqual(calls, [])
                else:
                    self.assertEqual(calls[-1], fail or next(iter(change)))

        check()
        for operation in answers:
            check(fail=operation)
        check(change={"status": b"?? private-fixture\n"})
        check(change={"ls-tree": answers["ls-tree"].replace(b"100644", b"120000", 1)})
        check(change={"rev-parse": b"b"*40 + b"\n"})
        for key, value in (("LD_PRELOAD", ""), ("Ld_PrElOaD", "synthetic"),
                           ("dyLd_", ""), ("Dyld_Test", "synthetic")):
            check(extra={key: value})
        self.assertNotIn("private-fixture", self.output.getvalue())
        self.assertNotIn("synthetic", self.output.getvalue())

    def test_image_refusal_still_records_admission_and_elapsed_time(self):
        self.env["ImageVersion"] = "different"
        with self.assertRaises(SystemExit):
            self.snippet(0)
        self.read_clock()
        self.assertIn("phase admission-refused elapsed_ms 0", self.output.getvalue())
        self.clock.return_value += 17_000_000
        self.env.update(ADMISSION="failure", CHECKOUT="skipped", MEASURE="skipped")
        with self.assertRaises(SystemExit):
            self.snippet(3)
        self.assertIn("cold outcome admission elapsed_ms 17", self.output.getvalue())
        self.run_tool.assert_not_called()

    def test_checkout_or_source_guard_failure_keeps_time(self):
        self.snippet(0)
        self.read_clock()
        for checkout, measure, phase in (("failure", "skipped", "checkout"),
                                        ("success", "failure", "measure")):
            self.clock.return_value = self.start + 700_000_000
            self.env.update(ADMISSION="success", CHECKOUT=checkout, MEASURE=measure)
            with self.assertRaises(SystemExit):
                self.snippet(3)
            self.assertIn("cold outcome " + phase + " elapsed_ms 700", self.output.getvalue())
        self.run_tool.assert_not_called()

    def test_successful_steps_cannot_report_complete_after_deadline(self):
        self.snippet(0)
        self.read_clock()
        self.env.update(ADMISSION="success", CHECKOUT="success", MEASURE="success")
        for ms in (780000, 780001):
            self.clock.return_value = self.start + ms * 1_000_000
            with self.assertRaises(SystemExit):
                self.snippet(3)
            self.assertNotIn("cold outcome complete", self.output.getvalue())
            self.assertIn(f"cold outcome deadline elapsed_ms {ms}", self.output.getvalue())
        self.clock.return_value = self.start + 779_999_000_000
        self.snippet(3)
        self.assertIn("cold outcome complete elapsed_ms 779999", self.output.getvalue())

    def test_zero_exit_at_cleanup_cutoff_is_a_deadline_failure(self):
        self.snippet(0)
        self.read_clock()

        def command(args, **kwargs):
            if "remove" in args:
                self.clock.return_value = self.start + 780_000_000_000
            return subprocess.CompletedProcess(args, 0)

        self.run_tool.side_effect = command
        with self.assertRaises(SystemExit):
            self.snippet(2)
        evidence = self.output.getvalue()
        self.assertNotIn("elapsed_ms 780000 status 0", evidence)
        self.assertIn("phase product-cleanup elapsed_ms 780000 status deadline", evidence)
        self.assertNotIn("measurement-finished", evidence)

    def test_private_child_failures_and_launch_errors_do_not_print_raw_details(self):
        self.snippet(0)
        self.read_clock()
        marker = "private-fixture-path-42"
        stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        phases = ("discovery", "product-checkout", "staging-and-build", "product-cleanup")
        for index in (0, 1, 3):
            for launch_error in (False, True):
                with self.subTest(phase=phases[index], launch_error=launch_error):
                    calls = []

                    def command(args, **kwargs):
                        calls.append(args)
                        if len(calls) != index + 1:
                            return subprocess.CompletedProcess(args, 0)
                        if launch_error:
                            raise OSError(marker)
                        if kwargs.get("stdout") is None:
                            print(marker)
                        if kwargs.get("stderr") is None:
                            print(marker, file=stderr)
                        return subprocess.CompletedProcess(args, 2)

                    self.run_tool.side_effect = command
                    with self.assertRaisesRegex(SystemExit, "^cold phase failed$"):
                        self.snippet(2)
                    self.assertEqual(len(calls), index + 1)
                    self.assertNotIn(marker, self.output.getvalue() + stderr.getvalue())
                    status = "launch-failed" if launch_error else "2"
                    self.assertIn(f"phase {phases[index]} elapsed_ms 0 status {status}",
                                  self.output.getvalue())

    def test_success_preserves_only_sanitized_stage_output_and_runner_disposes_scratch(self):
        self.snippet(0)
        self.read_clock()
        outputs = []

        def command(args, **kwargs):
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            outputs.append(kwargs["stdout"])
            return subprocess.CompletedProcess(args, 0)

        self.run_tool.side_effect = command
        self.snippet(2)
        self.assertEqual(outputs, [subprocess.DEVNULL, subprocess.DEVNULL, None, subprocess.DEVNULL])
        self.assertIn("phase measurement-finished elapsed_ms 0 status 0", self.output.getvalue())
        job, = self.root.glob("d2-cold-*")
        self.assertTrue((job / "work").is_dir())

    def test_reduced_discovery_and_timed_out_build_retain_evidence(self):
        self.snippet(0)
        self.read_clock()
        clean = {"PATH": "/usr/bin:/bin", "D2_DEADLINE_NS": self.env["D2_DEADLINE_NS"]}
        calls = []

        def command(args, *, cwd, env, stdin, stdout, stderr):
            self.assertEqual(args[:2], ["/usr/bin/timeout", "--signal=KILL"])
            self.assertEqual(int(args[2]), 780 - len(calls))
            calls.append(args)
            if len(calls) == 1:
                directory = Path(env["TMP"])
                self.assertEqual(directory.name, "discovery")
                self.assertEqual(directory.parent.parent, self.root)
                self.assertTrue(directory.is_dir())
                self.assertEqual(env, dict(clean, TMP=str(directory), TEMP=str(directory),
                                           TMPDIR=str(directory)))
                self.assertIn("unittest", args)
            elif len(calls) == 2:
                self.assertIn("worktree", args)
            else:
                self.assertEqual(len(calls), 3)
                self.assertIn("phase staging-and-build elapsed_ms 2000 status start",
                              self.output.getvalue())
                self.assertEqual(env, clean)
                work = Path(args[-1])
                self.assertEqual(work.name, "work")
                self.assertTrue(work.is_dir() and not any(work.iterdir()))
                self.assertTrue((work.parent / "discovery").is_dir())
                self.clock.return_value = self.start + 780_000_000_000
                return subprocess.CompletedProcess(args, 137)
            self.clock.return_value += 1_000_000_000
            return subprocess.CompletedProcess(args, 0)

        self.run_tool.side_effect = command
        with self.assertRaisesRegex(SystemExit, "cold phase failed"):
            self.snippet(2)
        self.assertEqual(len(calls), 3)
        self.assertIn("phase staging-and-build elapsed_ms 780000 status 137", self.output.getvalue())
        self.assertNotIn(str(self.root), self.output.getvalue())



if __name__ == "__main__":
    unittest.main()
