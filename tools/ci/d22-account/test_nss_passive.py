"""Synthetic observations only, including every filesystem and identity call."""

import importlib.util
import io
import stat
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch


spec = importlib.util.spec_from_file_location(
    "inventory", Path(__file__).with_name("nss_passive.py"))
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


def regular(mode=0o644, size=100, owner=0):
    return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_size=size, st_uid=owner)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.system = SimpleNamespace(platform="linux", maxsize=2**63 - 1)
        self.os = Mock(spec=["open", "close", "stat", "fstat", "read", "path",
                             "uname", "confstr", "getresuid", "getresgid",
                             "O_DIRECTORY", "O_NOFOLLOW", "O_PATH",
                             "O_RDONLY", "O_NONBLOCK"])
        self.os.O_DIRECTORY, self.os.O_NOFOLLOW, self.os.O_PATH = 1, 2, 4
        self.os.O_RDONLY, self.os.O_NONBLOCK = 0, 8
        self.os.uname.return_value.machine = "x86_64"
        self.os.confstr.return_value = "glibc 2.39"
        self.os.getresuid.return_value = (1001,) * 3
        self.os.getresgid.return_value = (1002,) * 3
        self.os.open.side_effect = iter(range(1000))
        self.os.path.samestat.return_value = True
        self.files = {"libnss_systemd.so.2": regular(), "bwrap": regular(0o755)}
        self.release(b'ID=ubuntu\nVERSION_ID="24.04"\n')
        self.os.stat.side_effect = self.lookup
        self.enterContext(patch.object(inventory, "sys", self.system))
        self.enterContext(patch.object(inventory, "os", self.os))

    def release(self, data):
        self.files["os-release"] = regular(size=len(data))
        self.os.read.return_value = data

    def lookup(self, name, *, dir_fd, follow_symlinks):
        self.assertIs(follow_symlinks, False)
        result = self.files[name]
        if isinstance(result, Exception):
            raise result
        return result

    def output(self, success=False):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(inventory.main(), 0 if success else 1)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[-1], "ready_for_review=" + str(success).lower())
        for line in lines[:-1]:
            self.assertRegex(line, r"^(platform|process_ids|nss|bwrap)_(ok|missing|ineligible|unknown)=true$")
        return lines[:-1]

    def test_positive_only_means_ready_for_review(self):
        self.assertEqual(self.output(True), ["platform_ok=true", "process_ids_ok=true",
                                            "nss_ok=true", "bwrap_ok=true"])
        self.os.confstr.assert_called_once_with("CS_GNU_LIBC_VERSION")
        self.assertEqual(self.os.open.call_args_list, [
            call("/", 7), call("usr", 7, dir_fd=0), call("lib", 7, dir_fd=1),
            call("os-release", 10, dir_fd=2),
            call("/", 7), call("usr", 7, dir_fd=4), call("lib", 7, dir_fd=5),
            call("x86_64-linux-gnu", 7, dir_fd=6),
            call("/", 7), call("usr", 7, dir_fd=8), call("bin", 7, dir_fd=9)])
        self.assertEqual(self.os.stat.call_args_list, [
            call("os-release", dir_fd=2, follow_symlinks=False),
            call("libnss_systemd.so.2", dir_fd=7, follow_symlinks=False),
            call("bwrap", dir_fd=10, follow_symlinks=False)])
        self.os.read.assert_called_once_with(3, 8193)
        self.assertCountEqual(self.os.close.call_args_list, [call(i) for i in range(11)])

    def test_wrong_platform(self):
        for obj, attr, value in ((self.system, "platform", "darwin"),
                                 (self.system, "maxsize", 2**31 - 1),
                                 (self.os.uname.return_value, "machine", "aarch64")):
            with patch.object(obj, attr, value):
                self.assertEqual(self.output(), ["platform_ineligible=true"])
        self.os.open.assert_not_called()
        for data in (b"ID=debian\nVERSION_ID=24.04", b"ID=ubuntu\nVERSION_ID=22.04"):
            self.release(data)
            self.assertEqual(self.output(), ["platform_ineligible=true"])
        self.os.getresuid.assert_not_called()

    def test_unknown_libc_or_release(self):
        for value in (None, "", "unknown"):
            self.os.confstr.return_value = value
            self.assertEqual(self.output(), ["platform_unknown=true"])
        self.os.confstr.return_value = "glibc 2.39"
        for data in (b"", b"ID=ubuntu", b"ID=ubuntu\nVERSION_ID=24.04\nID=other",
                     b'ID=ubuntu\nVERSION_ID="24.04', b"ID=ubuntu\nVERSION_ID=24.04\0"):
            self.release(data)
            self.assertEqual(self.output(), ["platform_unknown=true"])

    def test_release_bounds_type_and_races(self):
        for info in (regular(size=8193), SimpleNamespace(st_mode=stat.S_IFLNK)):
            self.files["os-release"] = info
            self.assertEqual(self.output(), ["platform_unknown=true"])
        self.os.read.assert_not_called()
        self.release(b"ID=ubuntu\nVERSION_ID=24.04")
        self.os.path.samestat.return_value = False
        self.assertEqual(self.output(), ["platform_unknown=true"])
        self.os.read.assert_not_called()
        self.os.path.samestat.return_value = True
        self.files["os-release"].st_size += 1
        self.assertEqual(self.output(), ["platform_unknown=true"])

    def test_ancestor_refusal_closes_pin_without_fallback(self):
        self.os.open.side_effect = [99, NotADirectoryError("unreported")]
        self.assertEqual(self.output(), ["platform_unknown=true"])
        self.os.close.assert_called_once_with(99)
        self.os.stat.assert_not_called()

    def test_root_mixed_or_uncertain_process_ids(self):
        for method in ("getresuid", "getresgid"):
            for ids in ((0, 0, 0), (1, 2, 1), (1, 1, 0), (2**32 - 1,) * 3):
                with patch.object(self.os, method, return_value=ids):
                    self.assertEqual(self.output(), ["platform_ok=true",
                                                     "process_ids_ineligible=true"])
            with patch.object(self.os, method, side_effect=OSError("unreported")):
                self.assertEqual(self.output(), ["platform_ok=true", "process_ids_unknown=true"])

    def test_missing_and_uncertain_are_distinct_and_sanitized(self):
        self.files["libnss_systemd.so.2"] = FileNotFoundError("unreported")
        self.files["bwrap"] = PermissionError("unreported")
        self.assertEqual(self.output()[-2:], ["nss_missing=true", "bwrap_unknown=true"])
        self.files["libnss_systemd.so.2"] = OSError("unreported")
        self.files["bwrap"] = FileNotFoundError("unreported")
        self.assertEqual(self.output()[-2:], ["nss_unknown=true", "bwrap_missing=true"])

    def test_ineligible_installed_files(self):
        for name, key in (("libnss_systemd.so.2", "nss"), ("bwrap", "bwrap")):
            for bad in (regular(0o4755), regular(0o2755), regular(0o775),
                        regular(0o755, owner=1001), regular(0o755, size=0),
                        regular(0o700), SimpleNamespace(st_mode=stat.S_IFLNK),
                        SimpleNamespace(st_mode=stat.S_IFIFO)):
                with patch.dict(self.files, {name: bad}):
                    self.assertIn(key + "_ineligible=true", self.output())
        self.files["bwrap"] = regular(0o644)
        self.assertIn("bwrap_ineligible=true", self.output())


if __name__ == "__main__":
    unittest.main()
