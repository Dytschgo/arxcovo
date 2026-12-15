"""Offline regression checks. Run python3 -I -B test_base_stage.py."""

import hashlib
import importlib.util
import io
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid


spec = importlib.util.spec_from_file_location("base_stage", Path(__file__).with_name("base_stage.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

BIN = "usr/libexec/arxcovo/candidate"
UNIT = "etc/systemd/system/arx-candidate.service"
ROLES = {BIN: b"candidate", UNIT: b"[Service]\nType=exec\nExecStart=/" + BIN.encode() + b"\n"}
PID1 = "usr/lib/systemd/systemd"
VENDOR = "usr/lib/systemd/system/"
LIB = "usr/lib/x86_64-linux-gnu/"


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


class Contract(unittest.TestCase):
    def test_release_lock(self):
        self.assertEqual(len(base.PACKAGES), 30)
        for name in ("systemd", "libsystemd-shared", "systemd-userdbd", "libnss-systemd", "libsystemd0"):
            self.assertIn(name + "=259.5-0ubuntu3", base.PACKAGES)
        self.assertIn("libc6=2.43-2ubuntu2", base.PACKAGES)
        self.assertIn("dbus-daemon=1.16.2-2ubuntu4", base.PACKAGES)
        names = set()
        for spec, (size, sha, files) in base.PACKAGES.items():
            self.assertRegex(spec, r"^[a-z0-9.-]+=[a-zA-Z0-9.:+~-]+$")
            self.assertTrue(files and 0 < size <= 4 * 1024**2)
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
            for path, (source, length, digest) in files.items():
                self.assertNotIn(path, names)
                names.add(path)
                self.assertTrue(source.startswith("usr/") and ".." not in source)
                self.assertTrue(0 < length < 8 * 1024**2)
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertNotIn("/userdb/", path)
                self.assertTrue(path.startswith("usr/") or path in ("bin/sh", "lib64/ld-linux-x86-64.so.2"))
        self.assertEqual(len(names), 54)
        self.assertEqual({n for n in names if "libnss_" in n}, {LIB + "libnss_systemd.so.2"})
        self.assertTrue({
            PID1, PID1 + "-executor", PID1 + "-shutdown", PID1 + "-userdbd", PID1 + "-userwork",
            VENDOR + "systemd-userdbd.service", VENDOR + "systemd-userdbd.socket",
            VENDOR + "dbus.socket", VENDOR + "dbus.service", "usr/bin/dbus-daemon",
            "usr/share/dbus-1/system.conf", "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
            "lib64/ld-linux-x86-64.so.2", LIB + "libc.so.6", LIB + "libdbus-1.so.3",
            LIB + "libgcc_s.so.1", LIB + "libm.so.6", LIB + "libsystemd.so.0", LIB + "libseccomp.so.2",
            LIB + "systemd/libsystemd-shared-259.so", LIB + "systemd/libsystemd-core-259.so",
        } <= names)
        with patch.object(base, "LOCK_SHA256", "0" * 64):
            self.assertRaises(ValueError, base._pins)

    def test_linked_candidate_and_second_executable_fit_with_bounded_space(self):
        # Measured #921 musl, Sentinel debug=0 GNU, and post-D2-2 candidate/GNU libtests. Model lengths only.
        for measured in (110_300_640, 257_857_280, 268_766_696, 272_688_864):
            self.assertEqual(base._role_size(base._role_size(0, measured), measured), 2 * measured)
        maximum = 320 * 1024**2
        self.assertEqual(base._role_size(maximum, maximum), 2 * maximum)
        self.assertRaises(ValueError, base._role_size, 0, maximum + 1)
        self.assertRaises(ValueError, base._role_size, maximum, maximum + 1)
        self.assertRaises(ValueError, base._role_size, 2 * maximum, 1)
        self.assertEqual(base._INERT_SIZE, 128 * 1024**2)
        package_bytes = sum(length for _, _, files in base.PACKAGES.values()
                            for _, length, _ in files.values())
        self.assertGreater(base._IMAGE_SIZE - 2 * maximum - package_bytes, 8 * 1024**2)
        guest_view = (
            Path(__file__).resolve().parents[3]
            / "crates/arxd/src/service/owner_agreement/guest_view.rs"
        ).read_text(encoding="utf-8")
        match = re.search(r"(?m)^const ROLE_BYTES: u64 = (\d+) << 20;$", guest_view)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1)) * 1024**2, base.MAX_ROLE)

    def test_roles_cannot_add_views_shadow_units_or_escape(self):
        for path in ("etc/passwd", "etc/userdb/fixture.user", "run/userdb/a", "usr/lib/userdb/a",
                     "/"+BIN, BIN + "/../../x", BIN + "/a", BIN + "\0", BIN + "\\a",
                     BIN.replace("/", "//"), "etc/systemd/system/default.target",
                     "etc/systemd/system/dbus.service", "etc/systemd/system/systemd-userdbd.service",
                     UNIT + ".d/override.conf", UNIT + "\n", UNIT + "/../" + UNIT):
            with self.subTest(path=path):
                self.assertRaises(ValueError, base._roles, ROLES | {path: b"override"})
        for roles in ({}, {BIN: b"x"}, {UNIT: b"x"}, ROLES | {BIN: bytearray(b"x")},
                      ROLES | {BIN: b""}, ROLES | {UNIT: b"\0"}, ROLES | {UNIT: b"x" * 65537}):
            self.assertRaises(ValueError, base._roles, roles)

    def test_reserved_account_tree_and_collisions(self):
        for path in ("etc", "etc/group", "etc/userdb", "etc/userdb/a", "etc/nsswitch.conf",
                     BIN, "etc/systemd/system/default.target", "usr/../etc/other", "/etc/other"):
            with self.subTest(path=path):
                self.assertRaises(ValueError, base._root_tar, io.BytesIO(), {path: b"x"},
                                  base._roles(ROLES), time.monotonic_ns() + 10**9)

    def test_read_only_root_contains_control_binding_workspace(self):
        for entries in (base._INPUT_ONLY, base._roles(ROLES)):
            with self.subTest(target=entries["etc/systemd/system/default.target"]):
                stream = io.BytesIO()
                base._root_tar(stream, {}, entries, time.monotonic_ns() + 10**9)
                stream.seek(0)
                with tarfile.open(fileobj=stream) as root:
                    for name in ("work", "work/arxcovo"):
                        self.assertIn(name, root.getnames())
                        member = root.getmember(name)
                        self.assertTrue(member.isdir())
                        self.assertEqual((member.uid, member.gid, member.mode), (0, 0, 0o755))

    def test_clean_root_exact_overlay_and_dependencies(self):
        packages = {n: n.encode() for _, _, files in base.PACKAGES.values() for n in files}
        roles = ROLES | {"etc/systemd/system/arxcovo-events.socket": b"socket",
                         "etc/systemd/system/arxcovo-events.service": b"service"}
        stream = io.BytesIO()
        base._root_tar(stream, packages, base._roles(roles), time.monotonic_ns() + 10**10)
        overlay = base.account_images.base_overlay()
        with tarfile.open(fileobj=io.BytesIO(overlay)) as accounts:
            data = stream.getvalue()
            expected = accounts.getmembers()
            self.assertEqual(data[:accounts.offset], overlay[:accounts.offset])
        with tarfile.open(fileobj=io.BytesIO(data)) as root:
            names = root.getnames()
            self.assertEqual(names[:len(expected)], [m.name for m in expected])
            self.assertEqual(len(names), len(set(names)))
            self.assertFalse(any("userdb/" in n or "nscd" in n for n in names))
            self.assertTrue({"run", "dev", "proc", "sys", "tmp", "var/tmp", "etc/userdb"} <= set(names))
            for m in root:
                self.assertEqual((m.uid, m.gid, m.mtime, m.uname, m.gname), (0, 0, 0, "", ""))
                self.assertTrue(m.isreg() or m.isdir())
                self.assertFalse(m.mode & 0o7022)
                if "/" in m.name:
                    self.assertTrue(root.getmember(m.name.rsplit("/", 1)[0]).isdir())
            for n, content in (packages | roles).items():
                self.assertEqual(root.extractfile(n).read(), content)
            for path in (BIN, PID1, PID1 + "-executor", "usr/bin/dbus-daemon", "lib64/ld-linux-x86-64.so.2"):
                self.assertEqual(root.getmember(path).mode, 0o555)
            self.assertEqual(root.getmember(UNIT).mode, 0o444)
            self.assertIn(b"Requires=arx-candidate.service arxcovo-events.service arxcovo-events.socket\n",
                          root.extractfile("etc/systemd/system/default.target").read())
            for name in roles:
                if name.endswith(".service"):
                    dropin = root.extractfile(name + ".d/10-paired.conf").read()
                    for key in (b"Requires", b"After"):
                        self.assertIn(key + b"=dbus.service systemd-userdbd.service\n", dropin)


class Assembly(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tool = self.job / "mke2fs"
        self.tool.write_bytes(b"not executed")
        self.tool.chmod(0o500)
        self.now = 10**9
        self.deadline = self.now + 10 * 10**9
        self.calls = []
        self.defect = ""
        self.enterContext(patch.object(time, "monotonic_ns", side_effect=lambda: self.now))
        self.enterContext(patch.object(base.runtime, "_host"))
        self.enterContext(patch.object(base.account_images, "_caller_uid", return_value=self.job.stat().st_uid))
        self.enterContext(patch.object(base, "_IMAGE_SIZE", 1024**2))
        self.enterContext(patch.object(base, "PACKAGES", {
            "systemd=1": (*pin(b"deb"), {PID1: (PID1, *pin(b"ELF"))}),
        }))
        if os.name == "nt":
            for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
                self.enterContext(patch.object(os, flag, 0, create=True))
            self.enterContext(patch.object(base.runtime, "_owned"))
            real_lstat, real_fstat = Path.lstat, os.fstat

            def posix(info):
                return SimpleNamespace(st_mode=stat.S_IFMT(info.st_mode) | 0o700, st_uid=info.st_uid,
                                       st_size=info.st_size, st_nlink=info.st_nlink,
                                       st_dev=info.st_dev, st_ino=info.st_ino,
                                       st_file_attributes=info.st_file_attributes)

            self.enterContext(patch.object(Path, "lstat", lambda p: posix(real_lstat(p))))
            self.enterContext(patch.object(os, "fstat", lambda fd: posix(real_fstat(fd))))
        self.enterContext(patch.object(subprocess, "run", side_effect=self.command))

    def build(self):
        return base.build_base(self.job, self.tool, ROLES, self.deadline)

    def command(self, argv, *, cwd, env, stdin, stdout, stderr, **options):
        self.assertEqual(cwd.parent, self.job)
        self.assertEqual((stdin, stderr), (subprocess.DEVNULL,) * 2)
        self.assertEqual(env["TMPDIR"], str(cwd))
        seconds = (self.deadline - self.now) / 10**9
        self.now += 10**9
        if argv[0] == str(self.tool):
            self.calls.append("format")
            self.assertEqual(options, {"timeout": seconds, "check": True})
            self.assertEqual(stdout, subprocess.DEVNULL)
            self.assertEqual(set(env), {"HOME", "LC_ALL", "TMPDIR", "MKE2FS_CONFIG",
                                        "SOURCE_DATE_EPOCH", "E2FSPROGS_FAKE_TIME"})
            self.assertIn("root_owner=0:0,root_perms=0755", argv[argv.index("-E") + 1])
            self.assertIn("^has_journal", argv[argv.index("-O") + 1])
            with tarfile.open(argv[argv.index("-d") + 1]) as source:
                self.assertEqual(source.extractfile(PID1).read(), b"ELF")
                self.assertNotIn("usr/lib/userdb/other.user", source.getnames())
                self.assertEqual(source.extractfile(BIN).read(), ROLES[BIN])
            # Model the envelope only. This does not exercise Linux mke2fs.
            sb = bytearray(1024)
            struct.pack_into("<I", sb, 4, base._IMAGE_SIZE // 4096)
            sb[24] = 2
            sb[56:60] = b"\x53\xef\x01\x00"
            sb[96] = 0x40
            sb[104:120] = uuid.UUID(base._UUID).bytes
            if self.defect == "journal":
                sb[92] = 4
            if self.defect == "dirty":
                sb[58] = 0
            with Path(argv[-1]).open("r+b") as f:
                f.seek(1024)
                f.write(sb)
                if self.defect == "short":
                    f.truncate()
            return
        self.assertEqual(argv[:3], ["/usr/bin/timeout", "--signal=KILL", f"{seconds:.9f}s"])
        self.assertEqual(env["APT_CONFIG"], str(cwd / "config"))
        self.calls.append(argv[4])
        if argv[4] == "update":
            self.assertEqual(argv[3:], ["/usr/bin/apt-get", "update", "--error-on=any"])
            self.assertIn("signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                          "https://archive.ubuntu.com/ubuntu resolute main universe\n",
                          (cwd / "etc/sources.list").read_text())
            for name in ("Etc", "State", "Cache", "Log"):
                self.assertIn(f'Dir::{name} "{cwd}/', (cwd / "config").read_text())
        elif argv[4] == "download":
            self.assertEqual(argv[3:], ["/usr/bin/apt-get", "download", "systemd=1"])
            (cwd / "systemd_1.deb").write_bytes(b"bad" if self.defect == "deb" else b"deb")
        else:
            self.assertEqual(argv[3:], ["/usr/bin/dpkg-deb", "--fsys-tarfile", cwd / "systemd_1.deb"])
            with tarfile.open(fileobj=stdout, mode="w") as t:
                t.addfile(tarfile.TarInfo("./usr/lib/userdb/other.user"))
                m = tarfile.TarInfo("./" + PID1)
                if self.defect == "link":
                    m.type = tarfile.SYMTYPE
                    m.linkname = "/etc/passwd"
                    t.addfile(m)
                else:
                    m.size = 3
                    t.addfile(m, io.BytesIO(b"bad" if self.defect == "member" else b"ELF"))
        return SimpleNamespace(returncode=int(self.defect == "apt"))

    def test_one_private_stage_decreasing_budget(self):
        self.assertIs(type(self.build()), bytes)
        self.assertEqual(self.calls, ["update", "download", "--fsys-tarfile", "format"])
        self.assertEqual(list(self.job.iterdir()), [self.tool])

    def test_refuse_drift_before_unpack_or_format(self):
        for defect, count in (("apt", 1), ("deb", 2), ("link", 3), ("member", 3),
                              ("short", 4), ("journal", 4), ("dirty", 4)):
            with self.subTest(defect=defect):
                self.calls.clear()
                self.deadline = self.now + 10 * 10**9
                self.defect = defect
                self.assertRaises(ValueError, self.build)
                self.assertEqual(len(self.calls), count)
                self.assertEqual(list(self.job.iterdir()), [self.tool])

    def test_expired_or_extended_deadline_never_returns_image(self):
        for seconds, count in ((0, 0), (781, 0), (2, 2), (4, 4)):
            with self.subTest(seconds=seconds):
                self.deadline = self.now + seconds * 10**9
                self.calls.clear()
                self.assertRaises(TimeoutError, self.build)
                self.assertEqual(len(self.calls), count)
                self.assertEqual(list(self.job.iterdir()), [self.tool])

    def test_nonlocal_tool_refused_before_acquisition(self):
        self.tool = self.job.parent / "mke2fs"
        self.assertRaises(ValueError, self.build)
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main()
