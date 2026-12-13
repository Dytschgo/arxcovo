"""Portable contract tests. No formatter, guest or host account lookups."""

from contextlib import ExitStack
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("account_images", Path(__file__).with_name("account_images.py"))
images = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(images)


class Accounts(unittest.TestCase):
    def read_archive(self, data):
        self.assertIs(type(data), bytes)
        contents = {}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for entry in archive:
                self.assertNotIn(entry.name, contents)
                self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname), (0, 0, "", ""))
                self.assertEqual((entry.mtime, entry.pax_headers, entry.linkname), (0, {}, ""))
                if entry.isdir():
                    self.assertEqual(entry.mode, 0o755)
                    contents[entry.name] = None
                else:
                    self.assertEqual(entry.type, tarfile.REGTYPE)
                    private = entry.name in {"etc/shadow", "etc/gshadow"}
                    self.assertEqual(entry.mode, 0o400 if private else 0o444)
                    contents[entry.name] = archive.extractfile(entry).read()
        self.assertEqual(list(contents), sorted(contents))
        return contents

    def rows(self, data, fields):
        self.assertLessEqual(len(data), 1 << 20)
        self.assertTrue(data.endswith(b"\n"))
        rows = {}
        for line in data[:-1].decode("ascii").split("\n"):
            self.assertTrue(line.isprintable())
            name, *rest = line.split(":")
            self.assertRegex(name, r"^[a-z][a-z0-9-]*$")
            self.assertEqual(len(rest), fields - 1)
            self.assertNotIn(name, rows)
            rows[name] = rest
        return rows

    def test_base_custody_dispatch_and_local_parser_contract(self):
        raw = images.base_overlay()
        self.assertEqual(raw, images.base_overlay())
        files = self.read_archive(raw)
        self.assertEqual(files, {
            "etc": None, "etc/userdb": None,
            "etc/passwd": images.PASSWD, "etc/group": images.GROUP,
            "etc/shadow": files["etc/shadow"], "etc/gshadow": files["etc/gshadow"],
            "etc/nsswitch.conf": (b"passwd: systemd\ngroup: files\ninitgroups: files\n"
                                  b"shadow: files\ngshadow: files\nhosts: files\n"),
        })
        self.assertEqual(files["etc/nsswitch.conf"], images.NSSWITCH)
        users = self.rows(files["etc/passwd"], 7)
        groups = self.rows(files["etc/group"], 4)
        self.assertEqual(users["fixture"], ["x", "1061", "1072", "", "/nonexistent", "/bin/sh"])
        self.assertEqual(users["root"][1:3], ["0", "0"])
        self.assertEqual(users["nobody"][1:3], ["65534", "65534"])
        self.assertEqual(groups["root"], ["x", "0", ""])
        self.assertEqual(groups["sudo"], ["x", "27", ""])
        self.assertNotIn("wheel", groups)
        self.assertEqual(groups["base"], ["x", "1072", ""])
        self.assertEqual(groups["alternate"], ["x", "1073", ""])
        self.assertEqual(list(groups)[-1], "extra")
        self.assertEqual(groups["extra"], ["x", "1074", "fixture"])
        self.assertEqual([g for g, row in groups.items() if row[2]], ["extra"])
        self.assertEqual(len(users), len({int(row[1]) for row in users.values()}))
        gids = {int(row[1]) for row in groups.values()}
        self.assertEqual(len(groups), len(gids))
        self.assertTrue(all(int(row[2]) in gids for row in users.values()))
        shadow = self.rows(files["etc/shadow"], 9)
        gshadow = self.rows(files["etc/gshadow"], 4)
        self.assertEqual(shadow.keys(), users.keys())
        self.assertEqual(gshadow.keys(), groups.keys())
        self.assertTrue(all(row[0] == "!" for row in [*shadow.values(), *gshadow.values()]))

    def test_public_indexes_mirror_static_accounts_and_only_primary_changes(self):
        users = self.rows(images.PASSWD, 7)
        self.assertEqual(set(users), {
            "root", "nobody", "daemon", "messagebus", "systemd-network",
            "systemd-resolve", "systemd-timesync", "arx-candidate", "arx-observer",
            "arx-lookup", "fixture",
        })
        # ADR 0101 option 1: a dedicated static, locked non-login lookup identity.
        self.assertEqual(users["arx-lookup"], ["x", "982", "982", "", "/nonexistent", "/usr/sbin/nologin"])
        self.assertEqual(self.rows(images.GROUP, 4)["arx-lookup"], ["x", "982", ""])
        views = []
        for changed in (False, True):
            raw = images._userdb_tar(changed=changed)
            self.assertEqual(raw, images._userdb_tar(changed=changed))
            files = self.read_archive(raw)
            keys = set()
            for name, (_, uid, gid, _, home, shell) in users.items():
                if name in ("root", "nobody"):
                    continue
                keys.update((f"{name}.user", f"{uid}.user"))
                self.assertEqual(files[f"{name}.user"], files[f"{uid}.user"])
                self.assertEqual(json.loads(files[f"{name}.user"]), {
                    "uid": int(uid), "userName": name, "homeDirectory": home, "shell": shell,
                    "gid": 1073 if changed and name == "fixture" else int(gid), "locked": True,
                })
            self.assertEqual(set(files), keys)
            views.append(raw)
        self.assertEqual(views[0].count(b'"gid":1072'), 2)
        self.assertEqual(views[0].replace(b'"gid":1072', b'"gid":1073'), views[1])


class HostGuard(unittest.TestCase):
    def test_only_ordinary_linux_caller(self):
        with patch.object(images.sys, "platform", "win32"), self.assertRaises(ValueError):
            images._caller_uid()
        with patch.object(images.sys, "platform", "linux"):
            for uid, euid, gid, egid in ((0, 0, 1, 1), (1, 1, 0, 0), (1, 2, 1, 1), (1, 1, 2, 1)):
                with patch.multiple(os, create=True, getuid=lambda: uid, geteuid=lambda: euid,
                                    getgid=lambda: gid, getegid=lambda: egid), self.assertRaises(ValueError):
                    images._caller_uid()


class Assembly(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.job = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.tool = self.job / "bin" / "mke2fs"
        self.tool.parent.mkdir(mode=0o700)
        self.tool.write_bytes(b"unused")
        self.tool.chmod(0o700)
        self.now = 1_000_000_000
        self.deadline = self.now + 10_000_000_000
        self.sources = []
        self.stages = []
        self.run = stack.enter_context(patch.object(images.subprocess, "run", side_effect=self.format_image))
        stack.enter_context(patch.object(images.time, "monotonic_ns", side_effect=lambda: self.now))
        stack.enter_context(patch.object(images, "_caller_uid", return_value=self.job.stat().st_uid))
        if os.name == "nt":
            # Model POSIX permission bits only. Keep real inode, link and size checks.
            lstat, fstat = Path.lstat, os.fstat

            def posix(info):
                mode = 0o700 if stat.S_ISDIR(info.st_mode) else 0o600
                return SimpleNamespace(st_mode=stat.S_IFMT(info.st_mode) | mode, st_uid=info.st_uid,
                                       st_nlink=info.st_nlink, st_size=info.st_size,
                                       st_ino=info.st_ino, st_dev=info.st_dev,
                                       st_file_attributes=info.st_file_attributes)

            def metadata(path):
                info = posix(lstat(path))
                if path == self.tool:
                    info.st_mode |= 0o100
                return info

            stack.enter_context(patch.object(Path, "lstat", metadata))
            stack.enter_context(patch.object(os, "fstat", side_effect=lambda fd: posix(fstat(fd))))

    def build(self):
        return images.build_userdb_images(self.job, self.tool, self.deadline)

    def format_image(self, argv, *, cwd, env, timeout, **options):
        self.assertEqual(argv[0], str(self.tool))
        self.assertEqual(argv[argv.index("-t") + 1], "ext4")
        self.assertIn("root_owner=0:0,root_perms=0755", argv[argv.index("-E") + 1])
        self.assertEqual(options, dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, check=True))
        self.assertEqual(timeout, (self.deadline - self.now) / 1e9)
        self.assertEqual(cwd.parent, self.job)
        self.assertNotIn(cwd, self.stages)
        self.stages.append(cwd)
        self.assertEqual(set(env), {"LC_ALL", "HOME", "TMPDIR", "MKE2FS_CONFIG",
                                    "E2FSPROGS_FAKE_TIME", "SOURCE_DATE_EPOCH"})
        self.assertEqual(env["HOME"], str(cwd))
        self.assertEqual(env["TMPDIR"], str(cwd))
        tar, output = Path(argv[argv.index("-d") + 1]), Path(argv[-1])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(cwd.stat().st_mode), 0o700)
        for path in (tar, output, Path(env["MKE2FS_CONFIG"])):
            self.assertEqual(path.parent, cwd)
            self.assertTrue(path.is_file())
            self.assertEqual(path.stat().st_nlink, 1)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        source = tar.read_bytes()
        self.sources.append(source)
        # Model only the bounded output envelope. No actual filesystem creation.
        with output.open("r+b") as stream:
            stream.seek(1024 + 56)
            stream.write(b"\x53\xef")
            stream.seek(1024 + 96)
            stream.write(b"\x40")
            stream.seek(4096)
            stream.write(source)
        self.now += 2_000_000_000

    def assert_clean(self):
        self.assertEqual(list(self.job.iterdir()), [self.tool.parent])
        self.assertEqual(self.tool.read_bytes(), b"unused")

    def test_private_pair_and_single_decreasing_budget(self):
        pair = self.build()
        self.assertEqual(self.sources, [images._userdb_tar(changed=c) for c in (False, True)])
        self.assertEqual([c.kwargs["timeout"] for c in self.run.call_args_list], [10, 8])
        for image, source in zip((pair.control, pair.changed), self.sources, strict=True):
            self.assertIs(type(image), bytes)
            self.assertEqual(image[4096:4096 + len(source)], source)
        self.assert_clean()

    def test_expiration_before_or_during_either_formatter_discards_everything(self):
        for seconds, calls in ((0, 0), (2, 1), (3, 2), (781, 0)):
            with self.subTest(seconds=seconds):
                self.run.reset_mock()
                self.deadline = self.now + seconds * 1_000_000_000
                with self.assertRaises(TimeoutError):
                    self.build()
                self.assertEqual(self.run.call_count, calls)
                self.assert_clean()

    def test_formatter_timeout_removes_staging_without_retry(self):
        self.run.side_effect = subprocess.TimeoutExpired("mke2fs", 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.build()
        self.run.assert_called_once()
        self.assert_clean()

    def test_failed_second_tool_never_returns_control_alone(self):
        def fail_second(*args, **kwargs):
            if self.sources:
                raise subprocess.CalledProcessError(1, "mke2fs")
            self.format_image(*args, **kwargs)

        self.run.side_effect = fail_second
        with self.assertRaises(subprocess.CalledProcessError):
            self.build()
        self.assertEqual(self.run.call_count, 2)
        self.assert_clean()

    def test_refuse_bad_or_identical_outputs(self):
        for defect in ("short", "empty", "duplicate"):
            def invalid(argv, **kwargs):
                output = Path(argv[-1])
                if defect == "short":
                    output.write_bytes(b"short")
                elif defect == "duplicate":
                    self.format_image(argv, **kwargs)
                    with output.open("r+b") as stream:
                        stream.seek(4096)
                        stream.write(images._userdb_tar(changed=False))

            self.run.side_effect = invalid
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                self.build()
            self.assert_clean()

    def test_reject_nonlocal_tool_traversal_and_wrong_owner_before_staging(self):
        for tool in (Path("mke2fs"), self.job.parent / "mke2fs",
                     self.job / "bin" / ".." / "bin" / "mke2fs"):
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                images.build_userdb_images(self.job, tool, self.deadline)
        with self.assertRaises(ValueError):
            images._check_job(self.job, self.tool, self.job.stat().st_uid + 1)
        self.run.assert_not_called()
        self.assert_clean()

    def test_reject_unsafe_directory_or_binary_metadata(self):
        real = Path.lstat
        for target, changes in (
            (self.job, {"st_mode": stat.S_IFDIR | 0o777}),
            (self.tool.parent, {"st_mode": stat.S_IFLNK | 0o755}),
            (self.tool.parent, {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}),
            (self.tool, {"st_mode": stat.S_IFREG | 0o4755}),
            (self.tool, {"st_nlink": 2}),
        ):
            def metadata(path):
                info = real(path)
                if path != target:
                    return info
                fields = {k: getattr(info, k) for k in ("st_uid", "st_mode", "st_nlink")}
                return SimpleNamespace(**(fields | changes))

            with self.subTest(changes=changes), patch.object(Path, "lstat", metadata):
                with self.assertRaises(ValueError):
                    self.build()
        self.run.assert_not_called()
        self.assert_clean()

    @unittest.skipUnless(os.name == "posix", "POSIX filesystem permissions")
    def test_reject_writable_job_and_aliased_tool(self):
        alias = self.job / "alias"
        alias.symlink_to(self.tool.parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            images.build_userdb_images(self.job, alias / "mke2fs", self.deadline)
        self.job.chmod(0o777)
        with self.assertRaises(ValueError):
            self.build()
        self.job.chmod(0o700)
        (self.job / "other").hardlink_to(self.tool)
        with self.assertRaises(ValueError):
            self.build()
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
