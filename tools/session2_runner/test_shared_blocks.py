"""The card blocks in shared_blocks.py, run with forged, empty, cut-off, framed and
reordered input (most of it on Linux only) and with fake system calls. The real
kernel part runs in root_test.py on a disposable CI runner."""

import contextlib
import errno
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import plan_schema as schema
import session2_runner as runner
import shared_blocks as shared
from test_render_grant import BASH, LINUX

FRAME = runner.output_frame("S6-05", "S6-05.0123456789abcdef.log", 0, "complete", 9,
                            b"pass one\n").decode("ascii")


def bash(script, *args, timeout=60):
    return subprocess.run([BASH, "-c", script, "bash", *args], capture_output=True, text=True,
                          timeout=timeout)


@unittest.skipUnless(LINUX and os.path.exists("/usr/bin/python3"), "needs Linux and /usr/bin/python3")
class TakeOwnerFileTests(unittest.TestCase):
    """The test user stands in for root and for the owner login."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2take"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.owner, self.custody = self.root / "owner", self.root / "custody"
        for folder in (self.owner, self.custody):
            folder.mkdir()
            os.chmod(folder, 0o700)
        self.src, self.dest = self.owner / "value.json", self.custody / "value.json"
        self.data = b"pass one\npass two\n"
        self.src.write_bytes(self.data)

    def take(self, src=None, dest=None, limit="4096", want=None, mode="0400"):
        script = "set -euo pipefail\n" + shared.TAKE_OWNER_FILE + 'take_owner_file "$@"\necho reached\n'
        started = time.monotonic()
        proc = bash(script, str(src or self.src), str(dest or self.dest), limit,
                    want or hashlib.sha256(self.data).hexdigest(), mode)
        self.assertLess(time.monotonic() - started, 20)
        return proc

    def assert_refused(self, why, **kwargs):
        proc = self.take(**kwargs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("reached", proc.stdout)
        self.assertIn(f"refuse take_owner_file:{why}", proc.stderr)
        self.assertEqual(list(self.custody.iterdir()), [], "a refused copy was left behind")

    def test_a_good_file_becomes_a_private_checked_copy(self):
        proc = self.take()
        self.assertEqual((proc.returncode, proc.stdout), (0, "reached\n"), proc.stderr)
        self.assertEqual(self.dest.read_bytes(), self.data)
        self.assertEqual((self.dest.stat().st_mode & 0o7777, self.dest.stat().st_nlink), (0o400, 1))
        self.src.write_bytes(b"changed afterwards\n")
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_forged_empty_cut_framed_or_reordered_content_refuses(self):
        want = hashlib.sha256(self.data).hexdigest()
        for data in (b"forged\n", self.data[:-1], b"pass two\npass one\n", FRAME.encode(),
                     self.data + FRAME.encode()):
            self.src.write_bytes(data)
            self.assert_refused("digest", want=want)
        self.src.write_bytes(b"")
        self.assert_refused("custody", want=hashlib.sha256(b"").hexdigest())

    def test_links_pipes_directories_and_large_files_refuse(self):
        real = self.owner / "real"
        self.src.rename(real)
        self.src.symlink_to(real)
        self.assert_refused("OSError")
        self.src.unlink()
        os.link(real, self.src)
        self.assert_refused("custody")
        self.src.unlink()
        os.mkfifo(self.src)  # a blocking open would hang here
        self.assert_refused("custody")
        self.src.unlink()
        self.src.mkdir()
        self.assert_refused("custody")
        (self.root / "linked").symlink_to(self.owner)
        self.assert_refused("", src=self.root / "linked" / "real")
        (self.owner / "single").write_bytes(self.data)
        self.assert_refused("custody", src=self.owner / "single", limit=str(len(self.data) - 1))
        self.assertEqual(self.take(src=self.owner / "single", limit=str(len(self.data))).returncode, 0)

    def test_bad_arguments_and_destinations_refuse(self):
        self.assert_refused("path", src=f"{self.owner}/../owner/value.json")
        self.assert_refused("path", src="relative")
        self.assert_refused("ValueError", limit="many")
        self.assert_refused("FileNotFoundError", src=self.owner / "missing")
        os.chmod(self.custody, 0o770)
        self.assert_refused("destination")
        os.chmod(self.custody, 0o700)
        self.dest.write_bytes(b"already here\n")
        proc = self.take()
        self.assertIn("refuse take_owner_file:FileExistsError", proc.stderr)
        self.assertEqual(self.dest.read_bytes(), b"already here\n")


BLOCK_SOURCE = shared.DETACH_TEST_VOLUME.split("-B -c '\n", 1)[1].rsplit("' \"$@\"", 1)[0]


class DetachTestVolumeTests(unittest.TestCase):
    """The block that takes the test directory back, with a made-up mount table and
    fake system calls. No test here mounts anything; root_test.py does."""

    ARGS = ("strict", "/dev/loop41", "7:41", "0a0b0c0d-0000-4000-8000-0000000000aa", "501", "500",
            "claims=12:0:2001:2770", "lost+found=11:0:0:700")
    HOST = ("22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/example rw",
            "23 22 0:5 / /proc rw - proc proc rw")
    VOLUME = "500 22 7:41 / /srv/test rw,nosuid shared:9 - ext4 /dev/loop41 rw,grpquota"
    VIEW = "501 22 7:41 / /srv/quota-view ro,nosuid shared:9 - ext4 /dev/loop41 rw,grpquota"

    def setUp(self):
        self.assertNotIn("'", BLOCK_SOURCE)
        self.block = {"__name__": "block"}
        with mock.patch.dict(sys.modules, {"fcntl": sys.modules.get("fcntl") or types.ModuleType("fcntl")}):
            exec(compile(BLOCK_SOURCE, "detach_test_volume", "exec"), self.block)
        self.rows = [*self.HOST, self.VOLUME, self.VIEW]
        self.steps, self.codes, self.copies = [], {}, []
        self.attached, self.wrong, self.after_umount = True, [], lambda path: None
        self.clock, self.on_sleep = [0.0], lambda: None
        self.links = {"/proc/self/ns/mnt": "mnt:[1]", "/proc/1/ns/mnt": "mnt:[1]"}
        self.block.update(
            open=lambda path, mode: io.BytesIO("".join(row + "\n" for row in self.rows).encode()),
            call=self.call, root_only=self.root_only,
            check_device=lambda *args: self.steps.append("device"),
            released=lambda loop: self.steps.append("released") or not self.copies,
            holders=lambda device: self.steps.append("holders"),
            time=types.SimpleNamespace(monotonic=lambda: self.clock[0], sleep=self.sleep),
            audit=lambda top, expected: self.steps.append("audit") or self.wrong)

    def root_only(self, path, forbidden):
        """Others may pass through the system directories; mount points are root's alone."""
        self.assertEqual(forbidden, 0o022 if path in ("/", "/srv", "/run") else 0o077, path)
        return path not in self.codes

    def sleep(self, seconds):
        self.clock[0] += seconds
        self.on_sleep()

    def call(self, name, *args):
        path = next((a.decode() for a in args if isinstance(a, bytes)), "")
        self.steps.append(f"{name} {path}".strip())
        code = self.codes.get(f"{name} {path}".strip(), 0)
        if name == "unshare":
            self.assertEqual(args, (0x20000,), "a new mount namespace")
        elif name == "mount":
            flags = args[3].value
            if path == "/":  # private and recursive: nothing comes back to the host
                self.assertEqual((args[0], args[2], flags, args[4]), (None, None, 0x4000 | 0x40000, None))
            else:  # nosuid, nodev, noexec; writable, or the owner could not be changed
                self.assertEqual((args[1:3], flags, args[4]),
                                 ((b"/run/arxcovo-take-back/volume", b"ext4"), 2 | 4 | 8,
                                  b"nodiscard,grpquota"))
        if name == "umount2":
            self.assertEqual(args[1:], (8,), "only UMOUNT_NOFOLLOW: never force, never detach")
            tops = [row for row in self.rows if row.split()[4] == path]
            if not code and tops:
                self.rows.remove(tops[-1])
                self.after_umount(path)
        return code

    def report(self, args=None):
        """The same arguments, as S6-10-stop-recovery passes them."""
        return self.run_block("report", *(args or self.ARGS)[1:])

    def run_block(self, *args):
        out = io.StringIO()
        real = self.block["os"]
        with mock.patch.object(real, "readlink", self.links.__getitem__), \
                mock.patch.object(real.path, "exists", lambda path: self.attached), \
                mock.patch.object(real, "mkdir"), mock.patch.object(real, "rmdir"), \
                contextlib.redirect_stdout(out):
            try:
                self.block["main"](list(args or self.ARGS))
            except SystemExit as exc:
                return out.getvalue() + str(exc)
        return out.getvalue().strip()

    def assert_refuses(self, why, *args):
        text = self.run_block(*args)
        self.assertIn(f"refuse detach_test_volume:{why}", text)
        self.assertNotIn("pass", text)

    UMOUNTS = ["umount2 /srv/quota-view", "umount2 /srv/test"]
    AUDITED = ["unshare", "mount /", "mount /dev/loop41", "audit",
               "umount2 /run/arxcovo-take-back/volume", "released"]

    def test_the_view_goes_first_and_the_audit_is_private(self):
        self.assertEqual(self.run_block(), "pass detach_test_volume volume=detached audit=clean")
        self.assertEqual(self.steps, ["device", *self.UMOUNTS, "released", *self.AUDITED])
        self.assertEqual(self.rows, list(self.HOST))

    def test_it_runs_again_from_each_state_it_leaves(self):
        for rows, umounts in (([self.VOLUME], self.UMOUNTS[1:]), ([self.VIEW], self.UMOUNTS[:1]), ([], [])):
            self.rows, self.steps = [*self.HOST, *rows], []
            self.assertIn("audit=clean", self.run_block())
            self.assertEqual(self.steps, ["device", *umounts, "released", *self.AUDITED])

    def test_a_volume_that_was_never_audited_is_never_a_pass(self):
        """After a reboot nothing is attached, and the top directory on disk may still
        belong to the owner login. Only the recovery card may end here, with `done`."""
        self.rows, self.attached = list(self.HOST), False
        self.assert_refuses("not_attached:nothing was audited; S6-05-reattach")
        self.assertEqual(self.report(), "done detach_test_volume volume=not_attached audit=none")
        self.assertEqual(self.steps, [])

    def test_the_reattach_card_audits_before_any_host_mount(self):
        """It attaches the loop device and says with ID 0 that nothing may be mounted."""
        args = (*self.ARGS[:4], "0", "0", *self.ARGS[6:])
        self.rows = list(self.HOST)
        self.assertEqual(self.run_block(*args), "pass detach_test_volume volume=detached audit=clean")
        self.assertEqual(self.steps, ["device", "released", *self.AUDITED])
        self.steps, self.wrong = [], ["planted 'x'"]
        self.assert_refuses("audit:1 findings", *args)
        self.rows.append(self.VOLUME)
        self.assert_refuses("mounts:unexpected mount", *args)

    def test_the_recovery_card_ends_after_findings_and_still_reports_them(self):
        self.wrong = ["planted 'x'", "claims: not empty"]
        self.assert_refuses("audit:2 findings")  # S6-10-close
        for _ in range(2):  # S6-10-stop-recovery, as often as it runs
            text = self.report()
            self.assertEqual(text.splitlines(), [
                *("log detach_test_volume:found " + what for what in self.wrong),
                "done detach_test_volume volume=detached audit=findings:2"])
        self.wrong = []
        self.assertEqual(self.report(), "pass detach_test_volume volume=detached audit=clean")

    def test_the_recovery_card_is_as_strict_about_every_hold(self):
        for path in ("umount2 /srv/test", "/srv/test", "unshare", "mount /dev/loop41"):
            self.setUp()
            self.codes[path] = errno.EBUSY
            self.assertRegex(self.report(), "refuse detach_test_volume:(busy|mount_point|namespace|audit_mount)")
        self.setUp()
        self.copies.append("a private copy")
        self.assertIn("refuse detach_test_volume:still_in_use", self.report())
        self.setUp()
        self.rows.append("600 22 7:41 / /mnt rw - ext4 /dev/loop41 rw")
        self.assertIn("refuse detach_test_volume:mounts", self.report())

    def test_a_short_lived_user_costs_no_hold(self):
        self.codes["umount2 /srv/test"] = errno.EBUSY

        def on_sleep():
            if self.clock[0] > 3:
                self.codes.clear()
        self.on_sleep = on_sleep
        self.assertIn("audit=clean", self.run_block())
        self.assertNotIn("holders", self.steps)

    def test_what_appears_on_top_while_it_waits_is_refused_and_not_unmounted(self):
        self.codes["umount2 /srv/test"] = errno.EBUSY
        planted = "600 500 0:77 / /srv/test rw - fuse.example example rw"
        self.on_sleep = lambda: self.rows.append(planted)
        self.assert_refuses("mounts:unexpected mount 600")
        self.assertIn(planted, self.rows)

    def test_a_busy_volume_is_a_hold_and_nothing_is_forced(self):
        for index, path in enumerate(("/srv/quota-view", "/srv/test")):
            self.setUp()
            self.codes["umount2 " + path] = errno.EBUSY
            self.assert_refuses(f"busy:{path} is still in use; nothing was forced")
            self.assertEqual(list(dict.fromkeys(self.steps)),
                             ["device", *self.UMOUNTS[:index + 1], "holders"])
            self.assertGreater(self.steps.count("umount2 " + path), 10)
            self.assertLess(self.clock[0], 11)
        self.setUp()
        self.codes["umount2 /srv/test"] = errno.EPERM
        self.assert_refuses("umount:/srv/test:EPERM")

    def test_a_hidden_copy_in_another_namespace_is_a_hold(self):
        self.copies.append("a private copy")  # both unmounts worked, the device stays claimed
        self.assert_refuses("still_in_use")
        self.assertEqual(self.steps[-2:], ["released", "holders"])
        self.assertNotIn("unshare", self.steps)

    def test_stacked_nested_and_foreign_mounts_refuse_before_anything_changes(self):
        fuse = "- fuse.example example rw,user_id=1234"
        for row in (f"600 500 0:77 / /srv/test rw {fuse}", f"600 500 0:77 / /srv/test/claims rw {fuse}",
                    f"600 501 0:77 / /srv/quota-view/x rw {fuse}",
                    f"600 500 0:77 / /srv/test/a\rb\x0b7:41 rw {fuse}",
                    f"600 500 0:77 / /srv/test/a\\040b rw {fuse}",
                    "600 22 7:41 / /mnt rw - ext4 /dev/loop41 rw", self.VOLUME):
            with self.subTest(row=row):
                self.setUp()
                self.rows.append(row)
                self.assert_refuses("mounts:unexpected mount")
                self.assertEqual(self.steps, [])
        self.setUp()
        self.rows.append(f"600 22 0:77 / /srv/test-assets rw {fuse}")
        self.assertIn("audit=clean", self.run_block())

    def test_a_wrong_mount_id_device_type_or_root_refuses(self):
        for old, new in (("500 22", "499 22"), ("7:41", "7:42"), ("- ext4", "- btrfs"), ("7:41 / ", "7:41 /x ")):
            self.setUp()
            self.rows[2] = self.VOLUME.replace(old, new)
            self.assert_refuses("mounts:unexpected mount")
            self.assertEqual(self.steps, [])

    def test_a_mount_slipped_in_between_is_found_afterwards(self):
        def slip(path):
            if path == "/srv/quota-view":
                self.rows.append("600 500 0:77 / /srv/test rw - fuse.example example rw")
        self.after_umount = slip
        self.assert_refuses("mounts:unexpected mount 600")
        self.assertIn(self.VOLUME, self.rows)
        self.assertNotIn("unshare", self.steps)

    def test_other_refusals(self):
        self.links["/proc/self/ns/mnt"] = "mnt:[2]"
        self.assert_refuses("not_the_host_namespace")
        for path, why in (("/srv", "parent"), ("/srv/test", "mount_point"),
                          ("/run/arxcovo-take-back", "audit_directory"), ("unshare", "namespace"),
                          ("mount /", "namespace"), ("mount /dev/loop41", "audit_mount"),
                          ("umount2 /run/arxcovo-take-back/volume", "audit_umount")):
            self.setUp()
            self.codes[path] = errno.EINVAL
            self.assert_refuses(why)
        self.setUp()
        for args in ((), self.ARGS[1:], ("pass", *self.ARGS[1:]), self.ARGS[:6],
                     ("strict", "/dev/sda", *self.ARGS[2:]), ("strict", "/dev/loop41/../x", *self.ARGS[2:]),
                     (*self.ARGS, "claims=1:0:0:700"), (*self.ARGS[:6], "../x=1:0:0:700"),
                     (*self.ARGS[:6], "claims=1:0:0"), (*self.ARGS[:6], "claims=1:0:0:0700")):
            self.assert_refuses("usage", *(args or ("",)))
        self.assertEqual(self.steps, [])

    def test_findings_are_reported_after_the_volume_is_detached(self):
        self.wrong = ["planted 'x\\npass y'", "claims: not empty"]
        text = self.run_block()
        self.assertEqual(text.splitlines()[:2], ["log detach_test_volume:found " + w for w in self.wrong])
        self.assertIn("refuse detach_test_volume:audit:2 findings; the volume is detached", text)
        self.assertEqual(self.steps[-2:], self.AUDITED[-2:])
        self.assertEqual(self.rows, list(self.HOST))

    def test_the_exclusive_open_is_retried_and_other_errors_are_not_a_pass(self):
        fresh = {"__name__": "block", "fcntl": None}
        with mock.patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
            exec(compile(BLOCK_SOURCE, "detach_test_volume", "exec"), fresh)
        flags = types.SimpleNamespace(O_RDONLY=0, O_EXCL=1, O_NOFOLLOW=2, O_CLOEXEC=4)
        opened = []

        def fake(results, clock):
            def open_(path, how):
                opened.append(how)
                result = results.pop(0) if len(results) > 1 else results[0]
                if result:
                    raise OSError(result, "x")
                return 9
            flags.open, flags.close = open_, lambda fd: None
            fresh.update(os=flags, time=types.SimpleNamespace(monotonic=lambda: clock.pop(0), sleep=lambda s: None))
            return fresh["released"]("/dev/loop41")
        self.assertTrue(fake([0], [0]))
        self.assertTrue(fake([errno.EBUSY, errno.EBUSY, 0], [0, 1, 2]))
        self.assertFalse(fake([errno.EBUSY], [0, 1, 10]))
        with self.assertRaises(OSError):
            fake([errno.ENXIO], [0])
        self.assertEqual(set(opened), {7}, "each open is exclusive")

    def fresh(self):
        space = {"__name__": "block"}
        with mock.patch.dict(sys.modules, {"fcntl": sys.modules.get("fcntl") or types.ModuleType("fcntl")}):
            exec(compile(BLOCK_SOURCE, "detach_test_volume", "exec"), space)
        return space

    def test_root_only_means_a_directory_of_root_and_its_group(self):
        root_only = self.fresh()["root_only"]
        for mode, uid, gid, forbidden, good in (
                (0o40700, 0, 0, 0o077, True), (0o40755, 0, 0, 0o022, True), (0o40755, 0, 0, 0o077, False),
                (0o40775, 0, 0, 0o022, False), (0o40700, 1234, 0, 0o077, False),
                (0o40700, 0, 1234, 0o077, False), (0o100700, 0, 0, 0o077, False),
                (0o120700, 0, 0, 0o077, False)):
            facts = types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
            with mock.patch.object(os, "lstat", return_value=facts):
                self.assertEqual(root_only("/x", forbidden), good, (oct(mode), uid, gid))

    @unittest.skipUnless(LINUX, "needs pread and device numbers")
    def test_the_device_is_the_right_block_device_with_the_right_file_system(self):
        check = self.fresh()["check_device"]
        uuid = self.ARGS[3]
        image = bytearray(4096)
        image[1080:1082] = b"\x53\xef"
        image[1128:1144] = bytes.fromhex(uuid.replace("-", ""))
        with tempfile.NamedTemporaryFile() as handle:
            handle.write(image)
            handle.flush()

            def run(device="7:41", mode=0o60660, uuid=uuid):
                facts = types.SimpleNamespace(st_mode=mode, st_rdev=os.makedev(7, 41))
                with mock.patch.object(os, "fstat", return_value=facts):
                    check(handle.name, device, uuid)
            run()
            for bad in (dict(device="7:42"), dict(mode=0o100600), dict(uuid=uuid[:-1] + "b")):
                with self.assertRaisesRegex(SystemExit, "refuse detach_test_volume:device"):
                    run(**bad)
            handle.seek(1080)
            handle.write(b"\0\0")
            handle.flush()
            with self.assertRaisesRegex(SystemExit, "refuse detach_test_volume:device"):
                run()

    def test_a_file_closed_meanwhile_does_not_hide_a_holder(self):
        space, out = self.fresh(), io.StringIO()
        links = {"/proc/self/ns/mnt": "a", "/proc/77/ns/mnt": "a", "/proc/77/fd/5": "/srv/test/claims"}

        def readlink(path):
            if path not in links:
                raise FileNotFoundError(errno.ENOENT, "x")
            return links[path]
        with mock.patch.object(os, "listdir", lambda path: {"/proc": ["77", "x"]}.get(path, ["3", "5"])), \
                mock.patch.object(os, "readlink", readlink), contextlib.redirect_stdout(out):
            space["holders"]("7:41")
        self.assertEqual(out.getvalue(), "log detach_test_volume:possible holder pid=77\n")

    @unittest.skipUnless(LINUX, "needs directory descriptors")
    def test_the_audit_on_real_directories(self):
        space = {"__name__": "block"}
        exec(compile(BLOCK_SOURCE, "detach_test_volume", "exec"), space)
        extras = {}
        space["extras"] = lambda fd: extras.get(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")), [])

        def audit(change=None):
            with tempfile.TemporaryDirectory() as root:
                top = Path(root) / "top"
                top.mkdir()
                expected = {}
                for name in ("claims", "probe"):
                    (top / name).mkdir()
                    os.chmod(top / name, 0o2770)
                    st = os.lstat(top / name)
                    expected[name] = f"{st.st_ino}:{st.st_uid}:{st.st_gid}:2770"
                space["ROOT_INODE"] = os.lstat(top).st_ino
                if change:
                    change(top)
                with mock.patch.object(os, "fchown") as chown:
                    wrong = space["audit"](str(top), expected)
                self.assertEqual(chown.call_args.args[1:], (0, 0))
                self.assertEqual(top.stat().st_mode & 0o7777, 0o700)
                return sorted(wrong)

        self.assertEqual(audit(), [])
        self.assertEqual(audit(lambda top: (top / "claims" / "x").write_text("")), ["claims: not empty"])
        self.assertEqual(audit(lambda top: (top / "claims").rmdir()), ["claims: missing"])

        def replaced(make):
            def change(top):
                (top / "claims").rename(top / "moved")
                make(top / "claims")
            return change
        for make in (lambda p: p.symlink_to("/etc"), os.mkfifo, lambda p: p.write_text("x")):
            self.assertEqual(audit(replaced(make)), ["claims: not a directory", "planted 'moved'"])
        self.assertRegex(audit(replaced(Path.mkdir))[0], r"^claims: is \d+:\d+:\d+:\d+, not \d+:")
        self.assertRegex(audit(lambda top: os.chmod(top / "probe", 0o777))[0], "^probe: is .*:777, not .*:2770$")
        # a planted name cannot forge a line or flood the log
        self.assertEqual(audit(lambda top: (top / "a\npass b\x1b[2K").symlink_to("/dev/zero")),
                         ["planted 'a\\npass b\\x1b[2K'"])
        many = audit(lambda top: [(top / f"n{i}").touch() for i in range(1200)])
        self.assertEqual((len(many), many[-1]), (21, "planted 1000 names or more"))
        extras.update(top=["attribute 'system.posix_acl_default'"], probe=["flags 0x10"])
        self.assertEqual(audit(), ["probe: flags 0x10", "top: attribute 'system.posix_acl_default'"])

    @unittest.skipUnless(LINUX, "needs extended attributes")
    def test_attributes_and_flags_that_chmod_leaves_are_found(self):
        space = {"__name__": "block"}
        exec(compile(BLOCK_SOURCE, "detach_test_volume", "exec"), space)

        def ioctl(flags):
            def fill(fd, request, buffer):
                self.assertEqual(request, 0x80086601)
                buffer[:4] = flags.to_bytes(4, "little")
            return types.SimpleNamespace(ioctl=fill)
        with mock.patch.object(os, "listxattr", return_value=["user.x\n"]):
            space["fcntl"] = ioctl(0x81010)
            self.assertEqual(space["extras"](0), ["attribute 'user.x\\n'", "flags 0x10"])
        with mock.patch.object(os, "listxattr", return_value=[]):
            space["fcntl"] = ioctl(0x80000)
            self.assertEqual(space["extras"](0), [])

    def test_the_printed_block_is_the_pinned_one(self):
        proc = subprocess.run([sys.executable, "-I", "-B", shared.__file__, schema.TAKE_BACK_BLOCK],
                              capture_output=True, timeout=60)
        self.assertEqual(hashlib.sha256(proc.stdout).hexdigest(), schema.TAKE_BACK_BLOCK_SHA256)

    @unittest.skipUnless(LINUX and os.path.exists("/usr/bin/python3"), "needs Linux and /usr/bin/python3")
    def test_the_block_runs_from_bash_and_stops_the_card(self):
        def run(*args):
            script = "set -euo pipefail\n" + shared.DETACH_TEST_VOLUME + 'detach_test_volume "$@"\necho reached\n'
            return bash(script, *args)
        for args, why in (((), "usage"), (self.ARGS, "")):  # without root the second one stops as well
            proc = run(*args)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            self.assertRegex(proc.stderr, rf"^refuse detach_test_volume:{why}[^\n]*\n$")


class LogCapacityTests(unittest.TestCase):
    @unittest.skipUnless(LINUX, "needs Linux /proc and GNU coreutils")
    def test_log_capacity_never_refuses(self):
        for stubs in ("", "grep() { return 2; }\ndf() { return 1; }\ncat() { return 1; }\n"
                      "sed() { return 1; }\n", "PATH=/nonexistent\n"):
            proc = bash("set -euo pipefail\n" + stubs + shared.LOG_CAPACITY + "log_capacity\necho reached\n")
            self.assertEqual((proc.returncode, proc.stdout.endswith("reached\n")), (0, True), proc.stdout)


if __name__ == "__main__":
    unittest.main()
