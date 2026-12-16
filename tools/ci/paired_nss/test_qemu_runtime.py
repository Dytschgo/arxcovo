"""Offline checks. Run with python3 -I -B test_qemu_runtime.py."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("runtime", Path(__file__).with_name("qemu_runtime.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


class Contract(unittest.TestCase):
    def test_real_lock(self):
        packages = q.PACKAGES
        self.assertEqual(len(packages), 46)
        self.assertIn("qemu-system-x86=1:10.2.1+ds-1ubuntu3", packages)
        self.assertIn("qemu-system-data=1:10.2.1+ds-1ubuntu3", packages)
        self.assertIn("seabios=1.17.0-1ubuntu1", packages)
        self.assertIn("libc6=2.43-2ubuntu2", packages)
        names = set()
        for spec, (size, sha, files) in packages.items():
            self.assertRegex(spec, r"^[a-z0-9.-]+=[a-zA-Z0-9.:+~-]+$")
            self.assertTrue(files and 0 < size < 16 * 1024**2)
            self.assertRegex(sha, r"^[a-f0-9]{64}$")
            for name, (member, length, digest) in files.items():
                self.assertNotIn(name, names)
                names.add(name)
                self.assertTrue(member.startswith("usr/") and ".." not in member)
                self.assertTrue(0 < length < 32 * 1024**2)
                self.assertRegex(digest, r"^[a-f0-9]{64}$")
        libraries = {n for n in names if n.startswith("lib/")}
        self.assertEqual(len(libraries), 47)
        self.assertTrue({"lib/libc.so.6", "lib/libseccomp.so.2", "lib/libgcc_s.so.1"} <= libraries)
        self.assertEqual(names - libraries, {*q.PROGRAMS, "share/bios-256k.bin",
                                             "share/linuxboot_dma.bin", "share/linuxboot.bin",
                                             "share/kvmvapic.bin"})

    def test_runner_and_privilege_drift(self):
        runner = dict(RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Linux", RUNNER_ARCH="X64",
                      ImageOS="ubuntu26", ImageVersion="20261214.36.1")
        release = dict(ID="ubuntu", VERSION_ID="26.04", VERSION="26.04.1 LTS (Resolute Raccoon)")
        with (patch.dict(os.environ, runner), patch.object(q.sys, "platform", "linux"),
              patch.object(os, "uname", return_value=SimpleNamespace(machine="x86_64"), create=True),
              patch.object(os, "getresuid", return_value=(1, 1, 1), create=True) as uid,
              patch.object(os, "getresgid", return_value=(2, 2, 2), create=True),
              patch.object(os, "getgroups", return_value=[2], create=True),
              patch.object(q.platform, "freedesktop_os_release", return_value=release)):
            versions = {"20261129.15.1", "20261214.36.1"}
            self.assertEqual(q.IMAGE_VERSIONS, versions)
            for version in versions:
                with self.subTest(version=version), patch.dict(os.environ, ImageVersion=version):
                    q._host("/work")
            for version in ("20261215.1.1", "20261214.36.1 ", ""):
                with self.subTest(version=version), patch.dict(os.environ, ImageVersion=version):
                    self.assertRaises(ValueError, q._host, "/work")
            with patch.dict(os.environ):
                del os.environ["ImageVersion"]
                self.assertRaises(ValueError, q._host, "/work")
            for key in runner:
                with self.subTest(key=key), patch.dict(os.environ, {key: "drift"}):
                    self.assertRaises(ValueError, q._host, "/work")
            with patch.dict(release, VERSION="26.04.2 LTS (Resolute Raccoon)"):
                self.assertRaises(ValueError, q._host, "/work")
            self.assertRaises(ValueError, q._host, '/work"')
            for uid.return_value in ((0, 0, 0), (1, 0, 1), (1, 1, 2)):
                self.assertRaises(ValueError, q._host, "/work")

    def test_owner_and_permissions(self):
        with patch.object(os, "getuid", return_value=1000, create=True):
            for uid, mode in ((1001, 0o400), (1000, 0o440), (1000, 0o4400)):
                info = SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode)
                self.assertRaises(ValueError, q._owned, info, 0o400)


class Stage(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.deadline = time.monotonic_ns() + 30_000_000_000
        self.enterContext(patch.object(q, "_host"))
        if os.name == "nt":
            self.enterContext(patch.object(q, "_owned"))
            for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
                self.enterContext(patch.object(os, flag, 0, create=True))
        self.deb = b"archive"
        self.files = {name: ("usr/" + name, *pin(name.encode())) for name in
                      (*q.PROGRAMS, "lib/libc.so.6", "share/bios-256k.bin", "share/linuxboot_dma.bin")}
        self.enterContext(patch.object(q, "PACKAGES", {"fixture=1": (*pin(self.deb), self.files)}))
        self.calls = []
        self.link = False
        self.enterContext(patch.object(subprocess, "run", side_effect=self.command))

    def command(self, argv, *, cwd, env, stdout, stdin, stderr):
        self.assertEqual(argv[:2], ["/usr/bin/timeout", "--signal=KILL"])
        self.assertEqual((stdin, stderr), (subprocess.DEVNULL,) * 2)
        self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR", "LC_ALL", "APT_CONFIG"})
        self.assertEqual(cwd.parent, self.work)
        self.assertEqual(Path(env["APT_CONFIG"]), cwd / "config")
        self.calls.append(argv[3:])
        if argv[3:5] == ["/usr/bin/apt-get", "update"]:
            config = (cwd / "config").read_text()
            for name in ("Etc", "State", "Cache", "Log"):
                self.assertIn(f'Dir::{name} "{cwd}/', config)
            self.assertEqual((cwd / "etc/sources.list").read_text(),
                             "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                             "https://archive.ubuntu.com/ubuntu resolute main\n")
        elif argv[3:] == ["/usr/bin/apt-get", "download", "fixture=1"]:
            (cwd / "fixture_1_amd64.deb").write_bytes(self.deb)
        else:
            self.assertEqual(argv[3:], ["/usr/bin/dpkg-deb", "--fsys-tarfile",
                                        cwd / "fixture_1_amd64.deb"])
            with tarfile.open(fileobj=stdout, mode="w") as archive:
                for name in (*self.files, "extra"):
                    entry = tarfile.TarInfo("./usr/" + name)
                    entry.size = len(name)
                    if self.link:
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "/outside"
                        entry.size = 0
                    archive.addfile(entry, io.BytesIO(name.encode()))
        return subprocess.CompletedProcess(argv, 0)

    def test_stage_and_reverify_both_boots(self):
        with patch.dict(os.environ, APT_CONFIG="override", LD_PRELOAD="override"):
            root = q.stage_runtime(self.work, self.deadline)
        self.assertEqual(list(self.work.iterdir()), [root])
        self.assertEqual(len(self.calls), 3)
        self.assertIsNone(q.verify_runtime(root, self.deadline))
        self.assertRaises(FileExistsError, q.stage_runtime, self.work, self.deadline)
        for name in self.files:
            path = root / name
            path.chmod(0o600)
            path.write_bytes(b"x" * len(name))
            path.chmod(q._mode(name))
            self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)
            path.chmod(0o600)
            path.write_bytes(name.encode())
            path.chmod(q._mode(name))
        self.assertIsNone(q.verify_runtime(root, self.deadline))

    def test_unlisted_missing_and_aliased_files(self):
        root = q.stage_runtime(self.work, self.deadline)
        for name in ("modules/plugin.so", "lib/glibc-hwcaps", "share/extra", ".config"):
            (root / name).touch()
            self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)
            (root / name).unlink()
        path = root / "lib/libc.so.6"
        alias = self.work / "alias"
        alias.hardlink_to(path)
        self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)
        path.chmod(0o600)
        path.unlink()
        self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)
        if os.name == "posix":
            alias.chmod(0o400)
            path.symlink_to(alias)
            self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)
            (root / "lib").rename(self.work / "lib")
            (root / "lib").symlink_to(self.work / "lib")
            self.assertRaises(ValueError, q.verify_runtime, root, self.deadline)

    def test_archive_digest_before_unpack(self):
        self.deb = b"altered"
        self.assertRaises(ValueError, q.stage_runtime, self.work, self.deadline)
        self.assertEqual(len(self.calls), 2)

    def test_no_tar_links(self):
        self.link = True
        self.assertRaises(ValueError, q.stage_runtime, self.work, self.deadline)

    def test_one_deadline_through_download_and_verification(self):
        with patch.object(time, "monotonic_ns", side_effect=[1, 2, 3, 4, 6]):
            self.assertRaises(TimeoutError, q.stage_runtime, self.work, 5)
        self.assertEqual(len(self.calls), 2)
        with patch.object(time, "monotonic_ns", return_value=5):
            self.assertRaises(TimeoutError, q.verify_runtime, self.work / "runtime", 5)

    def test_apt_failure_stops_staging(self):
        subprocess.run.side_effect = None
        subprocess.run.return_value = subprocess.CompletedProcess([], 100)
        self.assertRaises(ValueError, q.stage_runtime, self.work, self.deadline)
        self.assertEqual(subprocess.run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
