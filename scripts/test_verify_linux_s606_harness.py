"""Offline S6-06 fixtures. Never invoke Cargo, ELF tools or the test binary."""

from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import textwrap
import unittest
from unittest.mock import call, patch

spec = importlib.util.spec_from_file_location(
    "harness", Path(__file__).with_name("verify-linux-s606-harness.py"))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
static = harness.static
release = harness.release
COMMIT = "ab" * 20
TEST = ("vm::linux_storage::native::stock::allocator::tests::"
        "bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status")
LISTING = f"{TEST}: test\n\n1 test, 0 benchmarks\n"
PIE = """  Class: ELF64
  Type: DYN (Position-Independent Executable file)
  Machine: Advanced Micro Devices X86-64
  LOAD 0x0000
  0x000000006ffffffb (FLAGS_1) Flags: NOW PIE
"""


class Workflow(unittest.TestCase):
    def test_separate_parallel_job_and_exact_upload(self):
        workflow = (release.ROOT / ".github/workflows/linux-release-package.yml").read_text("utf-8")
        job = workflow.split("\n  s606:\n")[1].split("\n  publisher:\n")[0]
        for forbidden in ("needs:", "secrets.", "continue-on-error"):
            self.assertNotIn(forbidden, job)
        for setting in ("permissions:\n      contents: read", "timeout-minutes: 14",
                        "runs-on: ubuntu-24.04", "ref: ${{ github.sha }}", "persist-credentials: false",
                        "toolchain: 1.95.0", "targets: x86_64-unknown-linux-musl",
                        "name: arxcovo-linux-s606-test-harness-${{ github.sha }}",
                        "if-no-files-found: error"):
            self.assertIn(setting, job)
        steps = ["Refuse loader overrides", "actions/checkout@", "test_verify_linux_s606_harness.py",
                 "cargo fetch --locked --target x86_64-unknown-linux-musl",
                 "unset CARGO_INCREMENTAL RUSTFLAGS", 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"',
                 'scripts/verify-linux-s606-harness.py "$RUNNER_TEMP/s606" "$GITHUB_SHA"',
                 "actions/upload-artifact@"]
        self.assertEqual(sorted(steps, key=job.index), steps)
        paths = textwrap.dedent(job.split("path: |\n")[1].split("          compression-level:")[0])
        self.assertEqual(paths.splitlines(), ["${{ runner.temp }}/s606/artifacts/" + name
                                              for name in ("arxd-s606-tests", "manifest.json")])

    def test_offline_build_rejects_missing_or_duplicate_cargo_json_executable(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        metadata = {"packages": [{"id": "app", "name": "arxd"}, {"id": "sys", "name": "libsqlite3-sys"}]}
        artifact = {"reason": "compiler-artifact", "package_id": "app",
                    "target": {"name": "arxd", "kind": ["lib"]}, "profile": {"test": True},
                    "executable": str(work / "target" / static.TARGET / "release/deps/arxd-abc")}
        for count in (0, 2):
            messages = (json.dumps(artifact) + "\n").encode() * count
            with patch.object(static, "cargo", side_effect=[
                    b"cargo 1.95.0", json.dumps(metadata).encode(), messages]) as cargo, \
                    patch.object(static, "run", side_effect=[b"rustc 1.95.0", b""]), \
                    self.assertRaisesRegex(static.RunError, "exactly one matching arxd executable"):
                harness.build(work)
            _, args, env, compiler = cargo.call_args.args
            self.assertEqual(args, ["test", "--locked", "--offline", "--no-run", "--lib",
                                    "--package", "arxd", "--release", "--target", "x86_64-unknown-linux-musl",
                                    "--message-format=json", "--config", "profile.release.package.arxd.opt-level=0"])
            self.assertEqual(compiler, "/usr/bin/musl-gcc")
            self.assertEqual(env["CARGO_TARGET_DIR"], str(work / "target"))


class Harness(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = work / "arxd-abc"
        self.source.write_bytes(b"libtest")
        self.source.chmod(0o755)
        self.digest = hashlib.sha256(b"libtest").hexdigest()
        self.candidate = static.Candidate(self.source, self.digest, work / "libsqlite3.a", "bc"*32)
        self.out = work / "artifacts"
        self.binary = self.out / "arxd-s606-tests"
        self.manifest = self.out / "manifest.json"
        if os.name == "nt":
            self.enterContext(patch.object(harness.stat, "S_IMODE", return_value=0o755))
        self.report = self.enterContext(patch.object(release, "report", side_effect=[PIE, LISTING]))
        self.log = self.enterContext(redirect_stdout(io.StringIO()))

    def test_only_list_ignored_exact_and_pin_staged_bytes(self):
        harness.verify(self.candidate, self.out, COMMIT)
        self.assertEqual(self.report.call_args_list, [
            call("/usr/bin/readelf", "-W", "-h", "-l", "-d", self.binary),
            call(self.binary, "--list", "--ignored", "--exact", TEST)])
        self.assertCountEqual(self.out.iterdir(), [self.binary, self.manifest])
        self.assertEqual(self.binary.read_bytes(), b"libtest")
        expected = (f'{{"binary":"arxd-s606-tests","bytes":7,"commit":"{COMMIT}",'
                    f'"sha256":"{self.digest}","test":"{TEST}"}}\n')
        self.assertEqual(self.manifest.read_bytes(), expected.encode())
        self.assertEqual(self.log.getvalue(), expected)

    def test_missing_duplicate_wrong_path_or_benchmark_cannot_publish(self):
        for index, listing in enumerate(("0 tests, 0 benchmarks\n", LISTING * 2,
                                         LISTING.replace("vm::", "other::"), f"{TEST}: benchmark\n")):
            self.report.side_effect = [PIE, listing]
            directory = self.out.with_name(f"case-{index}")
            with self.subTest(listing=listing), self.assertRaisesRegex(release.Refusal, "ignored S6-06"):
                harness.verify(self.candidate, directory, COMMIT)
            self.assertFalse((directory / "manifest.json").exists())

    def test_dynamic_sqlite_refused_before_listing(self):
        self.report.side_effect = [PIE + "  (NEEDED) Shared library: [libsqlite3.so.0]\n"]
        with self.assertRaisesRegex(release.Refusal, "static PIE"):
            harness.verify(self.candidate, self.out, COMMIT)
        self.assertEqual(self.report.call_count, 1)
        self.assertFalse(self.manifest.exists())

    def test_invalid_commit_empty_or_nonexecutable_input(self):
        for commit in ("a"*39, "0"*40, COMMIT.upper(), COMMIT + "\n"):
            with self.assertRaisesRegex(release.Refusal, "commit"):
                harness.verify(self.candidate, self.out, commit)
        with patch.object(os, "access", return_value=False), self.assertRaises(release.Refusal):
            harness.verify(self.candidate, self.out, COMMIT)
        self.source.write_bytes(b"")
        with self.assertRaisesRegex(release.Refusal, "executable"):
            harness.verify(self.candidate, self.out, COMMIT)
        self.report.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_changed_build_or_bad_staged_mode_refused_before_listing(self):
        with patch.object(harness.stat, "S_IMODE", return_value=0o644), self.assertRaises(release.Refusal):
            harness.verify(self.candidate, self.out, COMMIT)
        self.source.write_bytes(b"changed")
        with self.assertRaisesRegex(release.Refusal, "differs"):
            harness.verify(self.candidate, self.out.with_name("changed"), COMMIT)
        self.report.assert_not_called()

    def test_changed_bytes_during_listing_cannot_publish(self):
        def report(command, *args):
            if command == self.binary:
                self.binary.write_bytes(b"changed")
                return LISTING
            return PIE

        self.report.side_effect = report
        with self.assertRaisesRegex(release.Refusal, "differs"):
            harness.verify(self.candidate, self.out, COMMIT)
        self.assertFalse(self.manifest.exists())
