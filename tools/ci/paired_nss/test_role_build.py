"""Offline role-build controls. No toolchain, downloads or ELF execution."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import role_build as role
sys.path.pop(0)


STATIC = """  Class:                             ELF64
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  LOAD     0x000000 0x0000000000000000
 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
"""
DYNAMIC = STATIC + """  INTERP   0x000350 0x0000000000000350
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
"""
SHA = "a" * 40
PACKAGE = {"name": "arxd", "id": "workspace-arxd", "source": None,
           "manifest_path": str(role.ROOT / "crates/arxd/Cargo.toml")}
METADATA = {"packages": [PACKAGE], "workspace_members": [PACKAGE["id"]]}
DONE = {"reason": "build-finished", "success": True}
MUSL = "x86_64-unknown-linux-musl"
GNU = "x86_64-unknown-linux-gnu"
IMAGES = {"candidate": b"\x7fELF\x02\x01candidate", "gnu": b"\x7fELF\x02\x01gnu"}


def artifact(path):
    return {
        "reason": "compiler-artifact", "package_id": PACKAGE["id"],
        "manifest_path": PACKAGE["manifest_path"], "fresh": False,
        "target": {"name": "arxd", "kind": ["lib"],
                   "src_path": str(role.ROOT / "crates/arxd/src/lib.rs")},
        "profile": {"test": True, "opt_level": "0"}, "filenames": [str(path)], "executable": str(path),
    }


class Identity(unittest.TestCase):
    def test_requires_one_fresh_workspace_libtest_in_this_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve() / MUSL
            image = directory / "debug/deps/arxd-0123456789abcdef"
            image.parent.mkdir(parents=True)
            image.touch()
            good = artifact(image)
            self.assertEqual(role._artifact(METADATA, [good, DONE], directory), image)
            for change in ({"fresh": True}, {"package_id": "other"}, {"manifest_path": "other"},
                           {"profile": {"test": False, "opt_level": "0"}},
                           {"profile": {"test": True, "opt_level": "z"}},
                           {"profile": {"test": True}}, {"filenames": ["other"]},
                           {"target": dict(good["target"], kind=["bin"])},
                           {"target": dict(good["target"], src_path="other")},
                           artifact(image.parent / "arxd"), artifact(image.parent / "../other")):
                with self.subTest(change=change):
                    self.assertRaises(ValueError, role._artifact, METADATA,
                                      [good | change, DONE], directory)
            for messages in ([good, good, DONE], [DONE], [good, dict(DONE, success=False)]):
                self.assertRaises(ValueError, role._artifact, METADATA, messages, directory)
            self.assertRaises(ValueError, role._artifact, METADATA, [good, DONE], directory.parent / GNU)
            self.assertRaises(ValueError, role._artifact, dict(METADATA, workspace_members=[]),
                              [good, DONE], directory)

    def test_only_expected_pie_and_guest_dependencies(self):
        role._elf(STATIC, MUSL)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            role._elf(DYNAMIC, GNU)
        self.assertIn("libc.so.6 sha256=", log.getvalue())
        for report, target in (
            (DYNAMIC, MUSL), (STATIC, GNU), (STATIC.replace("PIE", ""), MUSL),
            (STATIC.replace("X86-64", "other"), MUSL), (STATIC.replace("DYN", "EXEC"), MUSL),
            (STATIC + " (NEEDED) Shared library: [libc.so.6]", MUSL),
            (DYNAMIC.replace("libc.so.6", "libevil.so.1"), GNU),
            (DYNAMIC.replace("libgcc_s.so.1", "libevil.so.1"), GNU),
            (DYNAMIC.replace("/lib64", "/tmp"), GNU), (DYNAMIC + " (RUNPATH) /tmp", GNU),
            (DYNAMIC + " (FILTER) other", GNU), (DYNAMIC + " (NEEDED) malformed", GNU),
        ):
            with self.subTest(report=report, target=target):
                self.assertRaises(ValueError, role._elf, report, target)
        with patch.object(role.stage.base_stage, "PACKAGES", {}):
            self.assertRaises(KeyError, role._elf, DYNAMIC, GNU)

    def test_refuse_unsafe_or_oversize_files_before_open(self):
        with patch.object(os, "getuid", return_value=11, create=True):
            for owner, mode, links, size in (
                (12, 0o755, 1, 20), (11, 0o777, 1, 20), (11, 0o644, 1, 20),
                (11, 0o4755, 1, 20), (11, 0o755, 2, 20), (11, 0o755, 1, 21),
            ):
                info = SimpleNamespace(st_uid=owner, st_mode=stat.S_IFREG | mode,
                                       st_nlink=links, st_size=size)
                with patch.object(Path, "lstat", return_value=info):
                    self.assertRaises(ValueError, role._read, Path("unused"), 20)


class Job(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = self.job / "role-build"
        self.start = time.monotonic_ns()
        self.deadline = self.start + role.stock.BUDGET_NS
        self.log = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, {
            "ARX_HOSTED_START_NS": str(self.start), "GITHUB_REPOSITORY": "Dytschgo/arxcovo",
            "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": SHA,
            "RUSTFLAGS": "private", "CC": "private", "CARGO_HOME": "private",
        }, clear=True))
        self.enterContext(patch.object(Path, "cwd", return_value=role.ROOT))
        self.enterContext(patch.object(role.stage.boots, "_host"))
        self.host = self.enterContext(patch.object(role.stage.qemu_runtime, "_host"))
        self.enterContext(patch.object(role.stage.qemu_runtime, "_private"))
        self.enterContext(patch.object(role.stock, "gcc_include", return_value="gcc-headers"))
        self.headers = self.enterContext(patch.object(role.stock, "stage_headers",
                                                      return_value=self.work / "bin"))
        self.enterContext(patch.object(role, "MUSL_LIBC", hashlib.sha256(b"libc").hexdigest()))
        self.enterContext(patch.object(os, "getuid", return_value=self.job.stat().st_uid, create=True))
        # Windows scratch files lack POSIX executable mode bits.
        if os.name == "nt":
            original = Path.lstat

            def mode(path):
                info = original(path)
                if path.name.startswith("arxd-"):
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o700, st_uid=info.st_uid,
                                           st_nlink=info.st_nlink, st_size=info.st_size,
                                           st_dev=info.st_dev, st_ino=info.st_ino)
                return info

            self.enterContext(patch.object(Path, "lstat", mode))
        self.calls = []
        self.git_status = b""
        self.head = SHA.encode()
        self.enterContext(patch.object(subprocess, "run", side_effect=self.command))

    def command(self, argv, *, env, cwd, stdin, stdout, stderr):
        self.assertEqual(argv[:2], ["/usr/bin/timeout", "--signal=KILL"])
        self.assertEqual((stdin, stderr), (subprocess.DEVNULL, subprocess.DEVNULL))
        self.assertNotIn("private", env.values())
        self.assertTrue(0 < float(argv[2][:-1]) <= 780)
        args = argv[3:]
        self.calls.append((args, env.copy()))
        tool = Path(args[0]).name
        data = b""
        if tool == "git":
            data = self.head if args[1] == "rev-parse" else self.git_status
        elif tool == "rustup":
            self.assertEqual(args, [role.stock.RUSTUP, "toolchain", "install", "1.95.0-" + GNU,
                                    "--profile", "minimal", "--target", MUSL, "--no-self-update"])
        elif tool in ("rustc", "cargo") and args[1] == "--version":
            data = f"{tool} 1.95.0".encode()
        elif tool == "rustc":
            directory = args[0].parent.parent / "lib/rustlib" / MUSL / "lib"
            (directory / "self-contained").mkdir(parents=True)
            (directory / "self-contained/libc.a").write_bytes(b"libc")
            data = str(directory).encode()
        elif tool == "cargo" and args[1] == "metadata":
            stdout.write(json.dumps(METADATA).encode())
        elif tool == "cargo" and args[1] == "test":
            target = args[args.index("--target") + 1]
            image = Path(env["CARGO_TARGET_DIR"]) / target / "debug/deps/arxd-0123456789abcdef"
            image.parent.mkdir(parents=True)
            image.write_bytes(IMAGES["candidate" if target == MUSL else "gnu"])
            image.chmod(0o700)
            stdout.write((json.dumps(artifact(image)) + "\n" + json.dumps(DONE)).encode())
        elif tool == "readelf":
            self.assertEqual(args[-1].read_bytes(), IMAGES[args[-1].name])
            data = (STATIC if args[-1].name == "candidate" else DYNAMIC).encode()
        elif tool != "python3" and not (tool == "cargo" and args[1] == "fetch"):
            self.fail("unexpected subprocess")
        return SimpleNamespace(returncode=0, stdout=data)

    def test_locked_clean_build_and_exact_result(self):
        roles = role.build_roles(self.job, self.deadline)
        self.assertEqual(roles, {"usr/libexec/arxcovo/" + k: v for k, v in IMAGES.items()})
        self.host.assert_called_once_with(self.job)
        self.headers.assert_called_once_with(self.work, unittest.mock.ANY, self.deadline, "gcc-headers")
        builds = []
        for i, (args, env) in enumerate(self.calls):
            if Path(args[0]).name != "cargo" or args[1] == "--version":
                continue
            self.assertIn("--locked", args)
            previous, clean = self.calls[i - 1]
            self.assertEqual(previous, [*role.CHECK, "--check-loader-env", "--static-run"])
            self.assertFalse(any(k.startswith("CC_") for k in clean))
            self.assertEqual(env["CARGO_TARGET_DIR"], str(self.work / "target"))
            if args[1] == "fetch":
                self.assertEqual(args[2:], ["--locked", "--target", MUSL, "--target", GNU])
                continue
            self.assertIn("--offline", args)
            if args[1] == "test":
                builds.append((args[args.index("--target") + 1], env))
                self.assertEqual([a for a in args[1:] if a.startswith("profile.test.package.")], [
                    "profile.test.package.arxd.opt-level=0",
                    'profile.test.package."sha2@0.10.9".opt-level=3',
                ])
                self.assertTrue({"--no-run", "--lib", "--package", "arxd", "--message-format=json",
                                 "profile.test.debug=0", 'profile.test.strip="symbols"'} <= set(args))
        self.assertEqual([t for t, _ in builds], [MUSL, GNU])
        self.assertEqual(builds[0][1]["CC_x86_64_unknown_linux_musl"], str(self.work / "bin/musl-gcc"))
        self.assertFalse(any(k.startswith("CC_") for k in builds[1][1]))
        self.assertNotIn(str(self.job), self.log.getvalue())
        self.assertRaises(ValueError, role.build_roles, self.job, self.deadline)

    def test_live_and_nonlive_admissions_are_distinct(self):
        self.assertRaises(ValueError, role.build_roles, self.job, self.deadline, live=True)
        with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"):
            self.assertRaises(ValueError, role.build_roles, self.job, self.deadline)
        self.assertFalse(self.calls)
        self.host.assert_not_called()

    def test_deadline_loader_and_host_refuse_before_tools(self):
        with patch.object(time, "monotonic_ns", return_value=self.deadline):
            self.assertRaises(TimeoutError, role.build_roles, self.job, self.deadline)
        self.assertRaises(ValueError, role.build_roles, self.job, self.deadline + 1)
        with patch.dict(os.environ, {"Ld_PrElOaD": "private"}):
            self.assertRaises(ValueError, role.build_roles, self.job, self.deadline)
        self.host.side_effect = ValueError("private")
        self.assertRaises(ValueError, role.build_roles, self.job, self.deadline)
        self.assertEqual(len(self.calls), 0)

    def test_dirty_tree_and_wrong_head_before_staging(self):
        self.head = b"b" * 40
        self.assertRaisesRegex(ValueError, "phase=source", role.build_roles, self.job, self.deadline)
        self.head = SHA.encode()
        self.git_status = b"?? private"
        self.assertRaises(ValueError, role._source, {}, self.deadline)
        self.headers.assert_not_called()
        self.assertNotIn("private", self.log.getvalue())

    def test_shared_cutoff_and_diagnostic_redaction(self):
        self.headers.side_effect = TimeoutError("private")
        with self.assertRaisesRegex(TimeoutError, "^role build deadline phase=headers$"):
            role.build_roles(self.job, self.deadline)
        self.assertNotIn("private", self.log.getvalue())

    def test_individual_executable_must_fit_even_with_pair_space_left(self):
        with patch.object(role.stage.base_stage, "MAX_ROLE", len(IMAGES["candidate"]) - 1):
            self.assertRaisesRegex(ValueError, "phase=candidate", role.build_roles, self.job, self.deadline)

    def test_pair_must_fit_base(self):
        with patch.object(role, "MAX_PAIR", sum(map(len, IMAGES.values())) - 1):
            self.assertRaisesRegex(ValueError, "phase=gnu", role.build_roles, self.job, self.deadline)


if __name__ == "__main__":
    unittest.main()
