"""Offline assembly and refusal controls. No downloads or guest execution."""
import contextlib
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_inputs as check
import stage
sys.path.pop(0)

boots = stage.boots
base = stage.base_stage
accounts = stage.account_images
PID1 = "usr/lib/systemd/systemd"
DBUS = "usr/lib/systemd/system/dbus.service"
BIN = "usr/libexec/arxcovo/candidate"
UNIT = "etc/systemd/system/arx-candidate.service"
ROLES = {BIN: b"test bytes", UNIT: b"[Service]\nExecStart=/" + BIN.encode() + b"\n"}


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


def debugfs(data):
    """Model ls -p and cat from the real builder tar, independently of readback."""
    result = {}
    header = b"/2/040755/0/0/.//\n/2/040755/0/0/..//\n"
    result["ls -p /"] = header + b"/11/040700/0/0/lost+found//\n"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for ino, member in enumerate(archive, 12):
            parent, _, name = member.name.rpartition("/")
            if member.isdir():
                result["ls -p /" + member.name] = header
                mode, size = "040755", ""
            else:
                mode, size = f"10{member.mode:04o}", str(member.size)
                result["cat /" + member.name] = archive.extractfile(member).read()
            result["ls -p /" + parent] += f"/{ino}/{mode}/0/0/{name}/{size}/\n".encode()
    return result


class StockTools(unittest.TestCase):
    def test_unsafe_source_or_parent_refused_before_copy(self):
        class ToolPath(PurePosixPath):
            def resolve(self, *, strict):
                return self

            def lstat(self):
                mode = (stat.S_IFDIR if self.name != "as" else stat.S_IFREG) | 0o755
                if self.name == altered:
                    return SimpleNamespace(st_mode=mode | extra, st_uid=owner, st_size=42)
                return SimpleNamespace(st_mode=mode, st_uid=0, st_size=42)

        with patch.object(stage, "Path", ToolPath):
            for altered, extra, owner in (("usr", 0o002, 0), ("bin", 0, 1), ("as", 0, 1),
                                          ("as", 0o020, 0), ("as", 0o4000, 0)):
                with self.subTest(altered=altered, extra=extra, owner=owner):
                    self.assertRaises(ValueError, stage._stock, None,
                                      time.monotonic_ns() + 10**9, "/usr/bin/as", copy=True)


class Assembly(unittest.TestCase):
    def setUp(self):
        self.start = time.monotonic_ns()
        self.end = self.start + boots.BUDGET_NS
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, dict(
            ARX_HOSTED_START_NS=str(self.start), GITHUB_EVENT_NAME="pull_request",
            GITHUB_REPOSITORY="Dytschgo/arxcovo", GITHUB_BASE_REF="main",
            GITHUB_HEAD_REF="test/linux-paired-account-boots", GITHUB_SHA="abc",
            RUNNER_TEMP=str(self.job)), clear=True))
        self.log = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

        def stub(module, name, **kw):
            return self.enterContext(patch.object(module, name, **kw))

        stub(boots, "_host")
        stub(stage.qemu_runtime, "_host")
        stub(stage.qemu_runtime, "_private")
        self.launch = stub(boots, "_boot", side_effect=AssertionError)
        self.stock = stub(stage, "_stock", side_effect=self.tool)
        stub(stage, "_run", side_effect=self.run_command)
        self.kernel = stub(stage.kernel_stage, "build_boot_files", return_value=(b"kernel", b"init"))
        stub(stage.kernel_stage, "_KERNEL", new=pin(b"kernel"))
        stub(stage.kernel_stage, "_INITRD_SHA256", new=pin(b"init")[1])
        packages = {PID1: b"manager", DBUS: b"unit"}
        stub(base, "PACKAGES", new={"pkg": (1, "pin", {
            name: (name, *pin(data)) for name, data in packages.items()
        })})
        self.files = {13: debugfs(accounts._userdb_tar(changed=False)),
                      14: debugfs(accounts._userdb_tar(changed=True))}
        self.opened = []
        self.closed = []
        self.defect = ""
        self.head = b"abc\n"

        def build(work, tool, entries, deadline):
            self.assertEqual((tool, deadline), (work / "mke2fs", self.end))
            stream = io.BytesIO()
            base._root_tar(stream, packages, entries, deadline)
            self.files[12] = debugfs(stream.getvalue())
            return b"base"

        self.build = stub(base, "_build", side_effect=build)
        self.images = stub(accounts, "build_userdb_images",
                           return_value=accounts.UserdbImages(b"control", b"changed"))
        stub(stage, "_seal", new=self.seal)
        self.verify = stub(boots, "_verify")
        self.runtime = stub(stage.qemu_runtime, "stage_runtime", side_effect=lambda w, d: w / "runtime")
        self.recheck = stub(stage.qemu_runtime, "verify_runtime", return_value=None)

    def tool(self, work, deadline, path, *, copy=False):
        self.assertEqual(deadline, self.end)
        return work / Path(path).name if copy else Path(path)

    @contextlib.contextmanager
    def seal(self, data, deadline, *, disk):
        fd = 10 + len(self.opened)
        self.assertEqual((deadline, disk), (self.end, fd >= 12))
        if self.defect == "partial" and fd == 13:
            raise OSError
        self.opened.append(fd)
        try:
            yield boots.Blob(fd, len(data), hashlib.sha256(data).digest())
        finally:
            self.closed.append(fd)

    def run_command(self, work, deadline, tool, *args, pass_fds=()):
        self.assertEqual(deadline, self.end)
        if tool.name == "git":
            return self.head
        if tool.name == "ld-linux-x86-64.so.2":
            self.assertEqual(args[-1], "--version")
            return b"QEMU emulator version 10.2.1\n"
        self.assertEqual(tool, work / "debugfs")
        fd, = pass_fds
        flag, command, disk = args
        self.assertEqual((flag, disk), ("-R", f"/proc/self/fd/{fd}"))
        data = self.files[fd][command]
        if command == "ls -p /work" and self.defect == "missing workspace":
            return b"".join(line for line in data.splitlines(keepends=True) if b"/arxcovo/" not in line)
        if command == "ls -p /etc" and self.defect == "wrong mode":
            return data.replace(b"/100444/0/0/passwd/", b"/100666/0/0/passwd/")
        if command == "ls -p /" and self.defect == "wrong owner":
            return data.replace(b"/040755/0/0/etc/", b"/040755/1/0/etc/")
        if self.defect == command:
            if fd == 14:
                return self.files[13][command]
            if fd == 12:
                if command.startswith("ls"):
                    return data + b"/99/100444/0/0/override.conf/9/\n"
                return data + b"x"
        return data

    def tearDown(self):
        self.launch.assert_not_called()
        self.assertIsNone(boots._active.get())
        self.assertEqual(self.closed, self.opened[::-1])
        self.assertEqual(list(self.job.iterdir()), [])

    def test_input_check_uses_all_five_no_roles_and_original_clock(self):
        self.assertEqual(check.main(), 0)
        self.assertIn("inert root", self.log.getvalue())
        self.assertNotIn("fixture", self.log.getvalue())
        self.assertEqual(self.opened, list(range(10, 15)))
        self.assertEqual([args.args[2] for args in self.stock.call_args_list], [
            "/usr/bin/git", "/usr/bin/as", "/usr/bin/objcopy", "/usr/bin/timeout",
            "/usr/bin/apt-get", "/usr/bin/dpkg-deb", "/usr/sbin/mke2fs", "/usr/sbin/debugfs",
        ])
        for call in (self.kernel, self.build, self.images, self.runtime, self.recheck):
            self.assertEqual(call.call_args.args[-1], self.end)
        self.assertEqual([c.args[0].fd for c in self.verify.call_args_list], self.opened)
        self.assertEqual(self.build.call_args.args[2], base._INPUT_ONLY)
        self.assertFalse(any("arxcovo/" in name for name in self.files[12]))
        self.assertNotIn(b"Requires", self.files[12]["cat /etc/systemd/system/default.target"])

    def test_bad_ref_clock_and_head_stop_before_build(self):
        for key, value in (("GITHUB_HEAD_REF", "unrelated"),
                           ("GITHUB_HEAD_REF", "TEST/linux-paired-account-boots"),
                           ("GITHUB_BASE_REF", "release"), ("LD_PRELOAD", "x"),
                           ("ARX_HOSTED_START_NS", str(self.start - boots.BUDGET_NS))):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                self.assertEqual(check.main(), 1)
        self.stock.assert_not_called()
        self.head = b"other\n"
        self.assertEqual(check.main(), 1)
        self.kernel.assert_not_called()

    def test_untrusted_bundle_never_stages_even_with_a_realistic_name(self):
        for roles in (None, {}, ROLES):
            with self.assertRaises(ValueError), stage.verified_inputs(self.start, self.end, roles=roles):
                self.fail()
        self.stock.assert_not_called()

    def test_reviewed_bytes_cannot_turn_inert_admission_into_launch_authority(self):
        with patch.object(stage, "_ROLE_PINS", {k: pin(v) for k, v in ROLES.items()}):
            for event in ("pull_request", "push"):
                with (patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF="refs/heads/main"),
                      self.assertRaises(ValueError), stage.verified_inputs(self.start, self.end, roles=ROLES)):
                    self.fail()
        with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"):
            self.assertRaises(ValueError, stage.check_assembly, self.start, self.end)
        self.stock.assert_not_called()

    def pins(self):
        # Exercise live assembly offline. Dispatch admission has its own tests.
        self.enterContext(patch.object(stage.live_dispatch, "context"))
        self.enterContext(patch.object(stage.live_dispatch, "confirm"))
        self.enterContext(patch.object(stage, "_ROLE_PINS", {k: pin(v) for k, v in ROLES.items()}))

    def test_wrong_or_incomplete_role_and_unit_pins(self):
        self.pins()
        for bundle in ({BIN: ROLES[BIN]}, ROLES | {UNIT: b"other"}, ROLES | {BIN: b"drift"},
                       ROLES | {BIN + "2": b"extra"}):
            with self.assertRaises(ValueError), stage.verified_inputs(self.start, self.end, roles=bundle):
                self.fail()
        self.stock.assert_not_called()

    def test_live_api_owns_exact_inputs_until_context_exit(self):
        self.pins()
        with stage.verified_inputs(self.start, self.end, roles=ROLES) as inputs:
            self.assertIs(boots._active.get()[0], inputs)
            self.assertIs(inputs.verify_runtime, self.recheck)
            self.assertEqual(inputs.runtime, self.runtime.call_args.args[0] / "runtime")
            self.assertEqual([b.fd for b in (inputs.kernel, inputs.initrd, inputs.base,
                                            inputs.control, inputs.changed)], self.opened)
            self.assertFalse(self.closed)
            self.assertIn(b"After=dbus.service systemd-userdbd.service",
                          self.files[12]["cat /" + UNIT + ".d/10-paired.conf"])
        with self.assertRaisesRegex(boots.BootError, "unstaged"):
            boots.run_pair(inputs, started_ns=self.start, deadline_ns=self.end)

    def test_readback_rejects_workspace_missing_from_builder_inventory(self):
        # Simulate an omission shared by the tar builder and its directory list.
        with patch.object(base, "_DIRECTORIES", base._DIRECTORIES - {"work/arxcovo"}):
            self.assertEqual(check.main(), 1)
        self.assertEqual(self.opened, list(range(10, 15)))
        self.assertIn("readback:", self.err.getvalue())
        self.runtime.assert_not_called()

    def test_readback_drift_or_partial_sealing_discards_the_whole_set(self):
        self.pins()
        for defect in ("partial", "wrong mode", "wrong owner", "missing workspace",
                       "cat /fixture.user", "cat /1061.user", "cat /etc/passwd",
                       "cat /etc/nsswitch.conf", "cat /" + PID1, "cat /" + DBUS, "cat /" + BIN,
                       "cat /" + UNIT, "cat /" + UNIT + ".d/10-paired.conf",
                       "cat /etc/systemd/system/default.target", "ls -p /etc/systemd/system",
                       "ls -p /etc/userdb"):
            with self.subTest(defect=defect):
                self.defect = defect
                self.opened.clear()
                self.closed.clear()
                with (self.assertRaises((ValueError, OSError)),
                      stage.verified_inputs(self.start, self.end, roles=ROLES)):
                    self.fail()
                self.assertEqual(self.closed, self.opened[::-1])
        self.runtime.assert_not_called()

    def test_live_caller_cannot_extend_reset_or_outlive_the_budget(self):
        self.pins()
        for start, end in ((self.start, self.end + 1), (self.start + 1, self.end + 1)):
            with self.assertRaises(ValueError), stage.verified_inputs(start, end, roles=ROLES):
                self.fail()
        self.stock.assert_not_called()
        with patch.object(time, "monotonic_ns", return_value=self.start) as clock:
            with self.assertRaises(TimeoutError), stage.verified_inputs(self.start, self.end, roles=ROLES):
                clock.return_value = self.end

    def test_verification_failure_suppresses_success_and_private_errors(self):
        self.recheck.side_effect = ValueError("private")
        self.assertEqual(check.main(), 1)
        self.assertNotIn("PASS", self.log.getvalue())
        self.assertNotIn("private", self.err.getvalue())
        self.assertNotIn(str(self.job), self.err.getvalue())
        self.assertRegex(self.err.getvalue(), r"at=stage:\d+(,stage:\d+){0,2}\s*$")

    def test_wrong_kernel_or_initrd_pin_refuses_before_root(self):
        for self.kernel.return_value in ((b"kernel", b"bad"), (b"bad", b"init")):
            self.assertEqual(check.main(), 1)
        self.build.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Linux sealed memfd")
class Seals(unittest.TestCase):
    def test_real_read_only_seals_and_cleanup_on_exception(self):
        data = bytearray(4096)
        data[1080:1082] = b"\x53\xef"
        end = time.monotonic_ns() + 10**9
        with self.assertRaisesRegex(ValueError, "abort"), stage._seal(bytes(data), end, disk=True) as blob:
            self.assertEqual(os.pread(blob.fd, len(data), 0), data)
            self.assertRaises(OSError, os.write, blob.fd, b"x")
            self.assertFalse(os.get_inheritable(blob.fd))
            raise ValueError("abort")
        self.assertRaises(OSError, os.fstat, blob.fd)


if __name__ == "__main__":
    unittest.main()
