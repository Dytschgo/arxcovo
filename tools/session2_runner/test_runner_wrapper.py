"""Compile and run the C wrapper (Linux with gcc only).

Test builds define ARXCOVO_TEST_ALLOW_NONROOT=1 so an unprivileged CI user can
exercise every check; expected owner then becomes the test user. The
production build (no define) is checked separately: it refuses non-root and
carries no test marker.
"""

import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import build_runner
import plan_schema as schema
from test_plan_schema import encode, make_plan

GCC = shutil.which("gcc")
LINUX = sys.platform.startswith("linux") and GCC is not None and os.path.exists("/proc/self/fd")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id").read_text().strip() if LINUX else ""

PROBE = b'''import json, os, sys
fd = int(os.environ["ARXCOVO_SESSION2_PLAN_FD"])
print(json.dumps({
    "argv": sys.argv[1:],
    "env": dict(os.environ),
    "isolated": sys.flags.isolated,
    "no_bytecode": sys.flags.dont_write_bytecode,
    "plan_sha256": __import__("hashlib").sha256(os.pread(fd, 1 << 20, 0)).hexdigest(),
    "fds": sorted(int(x) for x in os.listdir("/proc/self/fd")),
    "script_fd": int(sys.argv[0].rsplit("/", 1)[1]),
    "plan_fd": fd,
}))
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(LINUX, "the C wrapper tests need Linux and gcc")
class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2wrap"))
        os.chmod(self.root, 0o700)
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.state = self.root / "state"
        self.private = self.root / "private"
        for path in (self.state, self.private):
            path.mkdir(mode=0o700)
        self.python = self.private / "session2_runner.py"
        self.plan = self.private / "session2-plan.v2.json"
        self.sudoers_dir = self.root / "sudoers.d"
        self.sudoers_dir.mkdir(mode=0o755)
        (self.sudoers_dir / "10-other").write_bytes(b"other\n")
        self.sudoers = self.sudoers_dir / "arxcovo-session2"
        self.marker = self.state / "expired"
        # pad past several 64 KiB read buffers and many SHA-256 blocks
        self.python_bytes = PROBE + b"#" + b"x" * 200_003 + b"\n"
        self.plan_bytes = b'{"plan": "fixture"}\n'
        self.reset_files()

    def reset_files(self):
        for path, data in ((self.python, self.python_bytes), (self.plan, self.plan_bytes)):
            if path.is_symlink() or path.exists():
                path.unlink()
            path.write_bytes(data)
            os.chmod(path, 0o600)
        self.sudoers.write_bytes(b"grant\n")

    def build(self, test=True, boot_id=None, expires=None, python_sha=None, plan_sha=None,
              expires_boottime=None):
        out = Path(tempfile.mkdtemp(prefix="s2elf", dir=self.root))
        header = build_runner.render_pin_header(
            python_sha or sha(self.python_bytes), plan_sha or sha(self.plan_bytes),
            boot_id or BOOT_ID, expires if expires is not None else int(time.time()) + 3600,
            expires_boottime or int(time.clock_gettime(time.CLOCK_BOOTTIME)) + 3600,
            str(self.state), str(self.sudoers), str(self.python), str(self.plan),
            python_exe=os.path.realpath(sys.executable))
        (out / "runner_pins.h").write_text(header)
        elf = out / "session2-runner"
        defines = ("-DARXCOVO_TEST_ALLOW_NONROOT=1",) if test else ()
        build_runner.compile_wrapper(GCC, out, elf, defines)
        return elf

    def run_elf(self, elf, *args, **kwargs):
        return subprocess.run([str(elf), *args], capture_output=True, text=True, timeout=60, **kwargs)

    def assert_probe(self, proc, verb):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["argv"], [verb])
        self.assertEqual(set(out["env"]), {"PATH", "LC_ALL", "ARXCOVO_SESSION2_PLAN_FD"})
        self.assertEqual((out["env"]["PATH"], out["env"]["LC_ALL"]), ("/usr/bin", "C"))
        self.assertEqual((out["isolated"], out["no_bytecode"]), (1, 1))
        self.assertEqual(out["plan_sha256"], sha(self.plan_bytes))
        return out

    def assert_refused(self, proc, code, revoked=True):
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(self.sudoers.exists(), not revoked)

    def test_next_and_revoke_exec_the_pinned_runner(self):
        elf = self.build()
        for verb in ("next", "revoke"):
            out = self.assert_probe(self.run_elf(elf, verb), verb)
            # `revoke` removes the grant in C, before Python could fail to start
            self.assertEqual((self.sudoers.exists(), self.marker.exists()),
                             (verb == "next", verb == "revoke"))
            self.assertNotEqual(out["script_fd"], out["plan_fd"])

    def test_environment_and_descriptors_do_not_leak(self):
        elf = self.build()
        hostile = dict(os.environ, PYTHONPATH="/nonexistent", PYTHONSTARTUP="/x", PYTHONINSPECT="1",
                       PATH="/tmp", BASH_ENV="/x")
        leaked = os.open(os.devnull, os.O_RDONLY)
        os.dup2(leaked, 57)
        try:
            proc = self.run_elf(elf, "next", env=hostile, pass_fds=(57,))
        finally:
            os.close(57)
            os.close(leaked)
        out = self.assert_probe(proc, "next")
        self.assertNotIn(57, out["fds"])

    def test_argument_shape_is_exact(self):
        elf = self.build()
        for args in ((), ("next", "x"), ("NEXT",), ("next ",), ("revoke\n",), ("--timer-expire",),
                     ("",), ("nex",)):
            proc = self.run_elf(elf, *args)
            self.assertEqual(proc.returncode, 64, args)
            self.assertTrue(self.sudoers.exists())

    def test_tampered_runner_or_plan_revokes(self):
        elf = self.build()
        for path in (self.python, self.plan):
            with self.subTest(path=path.name):
                path.write_bytes(path.read_bytes() + b"#")
                self.assert_refused(self.run_elf(elf, "next"), 68)
                self.reset_files()
                self.assert_probe(self.run_elf(elf, "next"), "next")

    def test_custody_violations_revoke(self):
        elf = self.build()
        cases = {
            "symlink": lambda: (self.python.rename(self.root / "real.py"),
                                self.python.symlink_to(self.root / "real.py")),
            "mode": lambda: os.chmod(self.plan, 0o644),
            "hardlink": lambda: os.link(self.plan, self.root / "second"),
            "missing": lambda: self.plan.unlink(),
            "directory": lambda: (self.plan.unlink(), self.plan.mkdir()),
            "empty": lambda: self.plan.write_bytes(b""),
            "private_dir_mode": lambda: os.chmod(self.private, 0o770),
            "state_dir_mode": lambda: os.chmod(self.state, 0o755),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                mutate()
                self.assert_refused(self.run_elf(elf, "revoke"), 68)
                os.chmod(self.private, 0o700)
                os.chmod(self.state, 0o700)
                for extra in (self.root / "second", self.root / "real.py"):
                    if extra.exists():
                        extra.unlink()
                if self.plan.is_dir():
                    self.plan.rmdir()
                self.reset_files()

    def test_wrong_boot_revokes_on_next_but_revoke_still_runs(self):
        elf = self.build(boot_id="0a0b0c0d-0000-4000-8000-0000000000ff")
        self.assert_refused(self.run_elf(elf, "next"), 66)
        self.sudoers.write_bytes(b"grant\n")
        self.assert_probe(self.run_elf(elf, "revoke"), "revoke")

    def test_expiry_revokes_on_next_but_revoke_still_runs(self):
        elf = self.build(expires=int(time.time()) - 5)
        self.assert_refused(self.run_elf(elf, "next"), 67)
        self.assertFalse(self.sudoers.exists())
        self.assert_probe(self.run_elf(elf, "revoke"), "revoke")

    def test_the_boot_clock_alone_expires_the_grant(self):
        """The wall clock says an hour is left, as after someone set it back."""
        elf = self.build(expires_boottime=max(1, int(time.clock_gettime(time.CLOCK_BOOTTIME)) - 5))
        self.assert_refused(self.run_elf(elf, "next"), 67)
        self.assertTrue(self.marker.is_file())
        self.assert_probe(self.run_elf(elf, "revoke"), "revoke")

    def test_revoke_works_when_nothing_else_does(self):
        elf = self.build()
        cases = {
            "runner missing": lambda: self.python.unlink(),
            "plan changed": lambda: self.plan.write_bytes(b"other\n"),
            "marker cannot be written": lambda: self.marker.mkdir(),
            "marker is a pipe nobody reads": lambda: os.mkfifo(self.marker, 0o600),
            "no state directory": lambda: shutil.rmtree(self.state),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                self.reset_files()
                shutil.rmtree(self.state, ignore_errors=True)
                self.state.mkdir(mode=0o700)
                mutate()
                proc = self.run_elf(elf, "revoke")
                self.assertFalse(self.sudoers.exists(), proc.stderr)

    def test_revoke_works_with_too_little_memory_for_the_runner(self):
        elf = self.build()
        proc = subprocess.run(
            ["/bin/sh", "-c", 'ulimit -v 6000; exec "$0" revoke', str(elf)], capture_output=True,
            text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0, "the runner started after all")
        self.assertFalse(self.sudoers.exists(), proc.stderr)

    def test_a_caller_that_reads_nothing_cannot_hold_up_a_revocation(self):
        """stderr is a full pipe, SIGALRM blocked: the grant goes at once and the
        wrapper still ends. The marker failure has the most to say."""
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        self.addCleanup(os.close, write_end)
        os.set_blocking(write_end, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(write_end, b"x" * 65536)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(write_end, b"x")
        os.set_blocking(write_end, True)
        self.marker.symlink_to(self.root / "elsewhere")
        for elf, verb, code in ((self.build(expires=int(time.time()) - 5), "next", 67),
                                (self.build(), "revoke", 0)):
            with self.subTest(verb=verb):
                self.sudoers.write_bytes(b"grant\n")
                signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGALRM])
                try:
                    proc = subprocess.Popen([str(elf), verb], stdout=subprocess.DEVNULL,
                                            stderr=write_end)
                finally:
                    signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGALRM])
                self.addCleanup(proc.kill)
                started = time.monotonic()
                while self.sudoers.exists() and time.monotonic() - started < 20:
                    time.sleep(0.02)
                gone_after = time.monotonic() - started
                self.assertEqual(proc.wait(30), code)
                self.assertFalse(self.sudoers.exists())
                # only the test build's own banner may come before the unlink
                self.assertLess(gone_after, 2 + 1.5)
                self.assertLess(time.monotonic() - started, 2 + 3)  # one wait, not one each

    def test_a_caller_that_closed_its_pipe_cannot_end_a_revoke_half_way(self):
        elf = self.build()
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            proc = subprocess.run([str(elf), "revoke"], stdout=subprocess.PIPE, stderr=write_end,
                                  text=True, timeout=60)
        finally:
            os.close(write_end)
        self.assert_probe(proc, "revoke")  # the runner started, for the record and the cleanup
        self.assertFalse(self.sudoers.exists())

    def test_expired_wrapper_marks_before_the_grant_goes(self):
        import session2_runner as runner
        elf = self.build(expires=int(time.time()) - 5)
        ops = runner.PosixOps()
        before = ops.sudoers_snapshot(str(self.sudoers_dir))
        self.assert_refused(self.run_elf(elf, "next"), 67)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        after = ops.sudoers_snapshot(str(self.sudoers_dir))
        # a card finishing right at this boundary is excused, not aborted
        self.assertEqual(runner.sudoers_delta(before, after, "arxcovo-session2", sha(b"grant\n"),
                                              self.marker.exists()), "session2_grant_revoked")

    def test_wrong_boot_and_integrity_revocations_mark_too(self):
        elf = self.build(boot_id="0a0b0c0d-0000-4000-8000-0000000000ff")
        self.assert_refused(self.run_elf(elf, "next"), 66)
        self.assertTrue(self.marker.is_file())
        self.marker.unlink()
        self.reset_files()
        elf = self.build()
        self.plan.write_bytes(self.plan_bytes + b"#")
        self.assert_refused(self.run_elf(elf, "next"), 68)
        self.assertTrue(self.marker.is_file())

    def test_missing_state_dir_still_revokes(self):
        elf = self.build(expires=int(time.time()) - 5)
        shutil.rmtree(self.state)
        proc = self.run_elf(elf, "next")
        self.assert_refused(proc, 67)
        self.assertNotIn("could not write the revoke marker", proc.stderr)

    def test_symlinked_marker_is_not_followed_and_the_grant_still_goes(self):
        elf = self.build(expires=int(time.time()) - 5)
        target = self.root / "elsewhere"
        self.marker.symlink_to(target)
        proc = self.run_elf(elf, "next")
        self.assert_refused(proc, 67)
        self.assertFalse(target.exists())
        self.assertIn("could not write the revoke marker", proc.stderr)

    def test_sha256_padding_boundaries(self):
        for size in (1, 55, 56, 63, 64, 65, 119, 120, 128, 65535, 65536, 65537):
            with self.subTest(size=size):
                self.plan_bytes = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
                self.reset_files()
                self.assert_probe(self.run_elf(self.build(), "next"), "next")
        wrong = self.build(plan_sha="0" * 64)
        self.assert_refused(self.run_elf(wrong, "next"), 68)

    def test_production_build_refuses_non_root_and_has_no_test_marker(self):
        test_elf = self.build(test=True)
        self.assertIn(build_runner.TEST_MARKER, test_elf.read_bytes())
        elf = self.build(test=False)
        self.assertNotIn(build_runner.TEST_MARKER, elf.read_bytes())
        if os.geteuid() != 0:
            proc = self.run_elf(elf, "next")
            self.assertEqual(proc.returncode, 65)
            self.assertTrue(self.sudoers.exists())
        readelf = shutil.which("readelf")
        if readelf:
            dyn = subprocess.run([readelf, "-d", "-h", str(elf)], capture_output=True, text=True).stdout
            self.assertIn("DYN", dyn)
            self.assertRegex(dyn, r"BIND_NOW|FLAGS_1.*NOW")
            seg = subprocess.run([readelf, "-l", str(elf)], capture_output=True, text=True).stdout
            self.assertIn("GNU_RELRO", seg)

    def test_build_end_to_end_writes_deterministic_pins(self):
        now = int(time.time())
        plan_bytes = encode(make_plan(issued_utc_epoch=now - 60, expires_utc_epoch=now + 3600))
        plan_path = self.root / "plan.json"
        plan_path.write_bytes(plan_bytes)
        record = build_runner.build(plan_path, self.root / "out", GCC)
        pins_bytes = (self.root / "out" / "runner-pins.v1.json").read_bytes()
        self.assertEqual(build_runner.encode_pins(json.loads(pins_bytes)), pins_bytes)
        self.assertEqual(record["plan_sha256"], sha(plan_bytes))
        self.assertEqual(record["python_sha256"], sha((self.root / "out" / "session2_runner.py").read_bytes()))
        self.assertEqual(record["runner_sha256"], sha((self.root / "out" / "session2-runner").read_bytes()))
        self.assertEqual(record["paths"], schema.PRODUCTION_PATHS)
        header = (self.root / "out" / "runner_pins.h").read_text()
        self.assertIn(f'#define PINNED_PLAN_SHA256 "{sha(plan_bytes)}"', header)
        self.assertIn('#define PYTHON_EXE "/usr/bin/python3"', header)
        self.assertNotIn(b"ARXCOVO_TEST", (self.root / "out" / "session2-runner").read_bytes())
        with self.assertRaises(build_runner.BuildError):
            build_runner.build(plan_path, self.root / "out", GCC)


class HeaderTests(unittest.TestCase):
    def test_header_rejects_unsafe_literals(self):
        good = dict(python_sha256="a" * 64, plan_sha256="b" * 64,
                    boot_id="0a0b0c0d-0000-4000-8000-00000000000e", expires_utc_epoch=1_800_000_000,
                    expires_boottime_s=20_000,
                    state_dir="/var/lib/x", sudoers_path="/etc/sudoers.d/x", python_path="/p/x.py",
                    plan_path="/p/plan.json")
        header = build_runner.render_pin_header(**good)
        self.assertIn("#define EXPIRES_UTC_EPOCH 1800000000LL", header)
        self.assertIn("#define EXPIRES_BOOTTIME_S 20000LL", header)
        for key, value in (("python_sha256", "A" * 64), ("plan_sha256", "b" * 63),
                           ("boot_id", 'x"y'), ("expires_utc_epoch", "1"), ("expires_utc_epoch", -1),
                           ("expires_boottime_s", 0), ("expires_boottime_s", True),
                           ("state_dir", '/x" "y'), ("sudoers_path", "/x\\n"), ("python_path", "/a b"),
                           ("plan_path", "")):
            with self.assertRaises(build_runner.BuildError, msg=key):
                build_runner.render_pin_header(**dict(good, **{key: value}))

    def test_production_flags_are_hardened(self):
        for flag in ("-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie", "-fstack-protector-strong",
                     "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now"):
            self.assertIn(flag, build_runner.CFLAGS)
        self.assertFalse(any("ARXCOVO_TEST" in flag for flag in build_runner.CFLAGS))

    def test_source_never_enables_the_test_override_itself(self):
        source = (Path(build_runner.__file__).parent / "runner_wrapper.c").read_text()
        self.assertIn("#define ARXCOVO_TEST_ALLOW_NONROOT 0", source)
        self.assertNotIn("#define ARXCOVO_TEST_ALLOW_NONROOT 1", source)
        build_source = Path(build_runner.__file__).read_text()
        self.assertNotIn("-DARXCOVO_TEST_ALLOW_NONROOT", build_source)

    def test_wrapper_marker_is_the_runner_marker_and_comes_first(self):
        import session2_runner as runner
        source = (Path(build_runner.__file__).parent / "runner_wrapper.c").read_text()
        run = runner.Runner(encode(make_plan()), object())
        self.assertEqual(run.marker_path, run.plan.state_dir + "/expired")
        self.assertIn('#define MARKER_NAME "expired"', source)
        body = source[source.index("static void revoke_grant(void)"):]
        body = body[:body.index("\n}\n")]
        self.assertLess(body.index("mark_revoked()"), body.index("unlink(SUDOERS_PATH)"))
        self.assertLess(body.index("unlink(SUDOERS_PATH)"), body.index("say("))
        body = source[source.index("int main("):]
        self.assertLess(body.index("if (revoke)\n        revoke_grant();"), body.index("boot_matches()"))
        self.assertLess(body.index("boot_matches()"), body.index("unexpired()"))


if __name__ == "__main__":
    unittest.main()
