"""Offline checks: python3 -I -B test_kernel_stage.py. Never execute guest code."""
import hashlib
import io
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_stage as k
sys.path.pop(0)


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


def unpack(data):
    """Read newc independently, including ownership, padding and device numbers."""
    entries = {}
    offset = 0
    while data[offset:offset + 6] == b"070701":
        fields = [int(data[i:i + 8], 16) for i in range(offset + 6, offset + 110, 8)]
        ino, mode, uid, gid, links, mtime, size, dev, minor, rdev, rminor, length, check = fields
        offset += 110
        name = data[offset:offset + length]
        if (name[-1:] != b"\0" or any((uid, gid, mtime, dev, minor, check))
                or ino != len(entries) + 1 or name[:-1] in entries):
            raise ValueError
        offset = (offset + length + 3) & ~3
        entries[name[:-1]] = mode, links, rdev, rminor, data[offset:offset + size]
        offset = (offset + size + 3) & ~3
    if any(data[offset:]) or len(data) % 512:
        raise ValueError
    return entries


class Init(unittest.TestCase):
    def test_pinned_source_and_kernel(self):
        self.assertEqual(pin(Path(k.__file__).with_suffix(".S").read_bytes()), k._SOURCE)
        self.assertEqual(k._DEB, (
            16998120, "e08c352cfca2fdef34f216cb67dae41712abfc8d76e983d8608f95486aa2ee6b"))
        self.assertEqual(k._KERNEL, (
            17275272, "6f11cd68fc0d181bb4f9a72e2d0ec6a1c2a69a59f7b9bd6bf9538630d1102456"))

    def test_only_static_init_and_mount_points(self):
        for code in (b"x", b"abc\0", bytes(range(256))):
            elf = k._elf(code)
            archive = k._newc(elf)
            self.assertEqual(archive, k._newc(k._elf(code)))
            self.assertEqual(unpack(archive), {
                b"dev": (0o40755, 2, 0, 0, b""),
                b"dev/console": (0o20600, 1, 5, 1, b""),
                b"newroot": (0o40755, 2, 0, 0, b""),
                b"init": (0o100500, 1, 0, 0, elf),
                b"TRAILER!!!": (0, 1, 0, 0, b""),
            })
            self.assertEqual(elf[:7], b"\x7fELF\x02\x01\x01")
            self.assertEqual(struct.unpack_from("<HHIQQ", elf, 16), (2, 62, 1, 0x4000b0, 64))
            self.assertEqual(struct.unpack_from("<HHH", elf, 52), (64, 56, 2))
            self.assertEqual(struct.unpack_from("<II6Q", elf, 64),
                             (1, 5, 0, 0x400000, 0x400000, len(elf), len(elf), 4096))
            self.assertEqual(struct.unpack_from("<II", elf, 120), (0x6474e551, 6))
            self.assertEqual(elf[176:], code)

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                         "stock x86-64 Linux binutils")
    def test_real_assembly(self):
        archives = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                archives.append(k._initrd(Path(tmp), time.monotonic_ns() + 10_000_000_000))
        self.assertEqual(*archives)
        self.check_program(archives[0])

    def check_program(self, archive):
        # Decode the actual mount syscall arguments, including RIP-relative
        # strings, and require each nonzero return to branch to exit_group.
        code = unpack(archive)[b"init"][-1][176:]
        stop = code.index(bytes.fromhex("bf01000000 b8e7000000 0f05 0f0b"))

        def string(at, opcode):
            self.assertEqual(code[at:at + 3], bytes.fromhex(opcode))
            address = at + 7 + struct.unpack_from("<i", code, at + 3)[0]
            return code[address:code.index(0, address)].decode("ascii")

        calls = []
        mounts = []
        for i in range(len(code) - 1):
            if code[i:i + 2] != b"\x0f\x05":
                continue
            self.assertEqual(code[i - 5], 0xb8)
            nr, = struct.unpack_from("<I", code, i - 4)
            calls.append(nr)
            if nr in (35, 80, 161, 165):
                self.assertEqual(code[i + 2:i + 5], b"\x48\x85\xc0")
                if code[i + 5] == 0x75:
                    self.assertEqual(i + 7 + struct.unpack_from("b", code, i + 6)[0], stop)
                else:
                    self.assertEqual(code[i + 5:i + 7], b"\x0f\x85")
                    self.assertEqual(i + 11 + struct.unpack_from("<i", code, i + 7)[0], stop)
            if nr == 165:
                self.assertEqual(code[i - 18:i - 16], b"\x41\xba")
                mounts.append((string(i - 39, "488d3d"), string(i - 32, "488d35"),
                               string(i - 25, "488d15"), struct.unpack_from("<I", code, i - 16)[0],
                               string(i - 12, "4c8d05")))
            if nr == 59:
                self.assertEqual(string(i - 21, "488d3d"), "/usr/lib/systemd/systemd")
        self.assertEqual(calls, [39, 165, 21, 21, 35, 231, 165, 165, 80, 165, 165,
                                 161, 80, 165, 165, 165, 165, 165, 59])
        self.assertEqual(mounts, [
            ("devtmpfs", "/dev", "devtmpfs", 10, "mode=0755"),
            ("/dev/vda", "/newroot", "ext4", 1, "noload"),
            ("/dev/vdb", "/newroot/etc/userdb", "ext4", 15, "noload"),
            ("/dev", "dev", "", 8192, ""),
            (".", "/", "", 8192, ""),
            ("tmpfs", "/run", "tmpfs", 6, "mode=0755"),
            ("tmpfs", "/var", "tmpfs", 6, "mode=0755"),
            ("tmpfs", "/tmp", "tmpfs", 6, "mode=1777"),
            ("proc", "/proc", "proc", 14, ""),
            ("sysfs", "/sys", "sysfs", 14, ""),
        ])


class Stage(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.end = time.monotonic_ns() + 30_000_000_000
        self.host = self.enterContext(patch.object(k.boots, "_host"))
        self.runner = self.enterContext(patch.object(k.runtime, "_host"))
        if os.name == "nt":
            self.enterContext(patch.object(k.runtime, "_owned"))
            for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
                self.enterContext(patch.object(os, flag, 0, create=True))
        self.code, self.deb, self.kernel = b"code", b"archive", b"kernel"
        self.archive = k._newc(k._elf(self.code))
        self.enterContext(patch.object(k, "_INITRD_SHA256", pin(self.archive)[1]))
        self.enterContext(patch.object(k, "_DEB", pin(self.deb)))
        self.enterContext(patch.object(k, "_KERNEL", pin(self.kernel)))
        self.member = "./boot/vmlinuz-7.0.0-14-generic"
        self.kind = tarfile.REGTYPE
        self.copies = 1
        self.calls = []
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.command))

    def command(self, argv, *, cwd, env, stdout, stdin, stderr):
        self.assertEqual(cwd.parent, self.job)
        self.assertEqual(argv[:2], ["/usr/bin/timeout", "--signal=KILL"])
        self.assertEqual((stdin, stderr), (subprocess.DEVNULL,) * 2)
        self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR", "LC_ALL", "APT_CONFIG"})
        self.assertEqual(Path(env["APT_CONFIG"]), cwd / "config")
        args = argv[3:]
        self.calls.append(args[0])
        if args[0] == "/usr/bin/as":
            self.assertEqual(args[1:], ["--64", "--fatal-warnings", "-o", "init.o",
                                        Path(k.__file__).with_suffix(".S")])
        elif args[0] == "/usr/bin/objcopy":
            self.assertEqual(args[1:], ["-O", "binary", "-j", ".text", "init.o", "init.bin"])
            (cwd / "init.bin").write_bytes(self.code)
        elif args == ["/usr/bin/apt-get", "update", "--error-on=any"]:
            config = (cwd / "config").read_text()
            for name in ("Etc", "State", "State::status", "Cache", "Log"):
                self.assertIn(f'Dir::{name} "{cwd}/', config)
            self.assertEqual((cwd / "etc/sources.list").read_text(),
                             "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                             "https://archive.ubuntu.com/ubuntu resolute main\n")
        elif args == ["/usr/bin/apt-get", "download", "linux-image-7.0.0-14-generic=7.0.0-14.14"]:
            (cwd / "linux-image-7.0.0-14-generic_7.0.0-14.14_amd64.deb").write_bytes(self.deb)
        else:
            self.assertEqual(args, ["/usr/bin/dpkg-deb", "--fsys-tarfile",
                                    cwd / "linux-image-7.0.0-14-generic_7.0.0-14.14_amd64.deb"])
            with tarfile.open(fileobj=stdout, mode="w") as archive:
                for _ in range(self.copies):
                    entry = tarfile.TarInfo(self.member)
                    entry.type = self.kind
                    if entry.isreg():
                        entry.size = len(self.kernel)
                    else:
                        entry.linkname = "/outside"
                    archive.addfile(entry, io.BytesIO(self.kernel))
        return subprocess.CompletedProcess(argv, 0)

    def test_private_download_and_cleanup(self):
        with patch.dict(os.environ, APT_CONFIG="outside", LD_PRELOAD="outside"):
            self.assertEqual(k.build_boot_files(self.job, self.end), (self.kernel, self.archive))
        self.host.assert_called_once_with()
        self.runner.assert_called_once_with(self.job)
        self.assertEqual(self.calls, ["/usr/bin/as", "/usr/bin/objcopy", "/usr/bin/apt-get",
                                      "/usr/bin/apt-get", "/usr/bin/dpkg-deb"])
        self.assertEqual(list(self.job.iterdir()), [])

    def test_no_fallback_on_drift_or_ambiguous_member(self):
        for key, value, count in (("code", b"edit", 2), ("code", b"x" * 4097, 2),
                                  ("deb", b"altered", 4), ("kernel", b"drift!", 5),
                                  ("kernel", b"short", 5), ("member", "./boot/vmlinuz", 5),
                                  ("kind", tarfile.SYMTYPE, 5), ("kind", tarfile.LNKTYPE, 5),
                                  ("copies", 2, 5)):
            with self.subTest(key=key, size=len(str(value))), patch.object(self, key, value):
                self.calls.clear()
                self.assertRaises(ValueError, k.build_boot_files, self.job, self.end)
                self.assertEqual(len(self.calls), count)
                self.assertEqual(list(self.job.iterdir()), [])

    def test_aliased_assembler_output(self):
        def alias(*args, **kwargs):
            result = self.command(*args, **kwargs)
            if self.calls[-1] == "/usr/bin/objcopy":
                tmp = kwargs["cwd"]
                (tmp / "alias").hardlink_to(tmp / "init.bin")
            return result

        self.run.side_effect = alias
        self.assertRaises(ValueError, k.build_boot_files, self.job, self.end)
        self.assertEqual(len(self.calls), 2)

    def test_refuse_before_tools(self):
        for deadline in (0, time.monotonic_ns() + 781_000_000_000):
            self.assertRaises(TimeoutError, k.build_boot_files, self.job, deadline)
        with patch.object(k, "_SOURCE", (k._SOURCE[0], "0" * 64)):
            self.assertRaises(ValueError, k.build_boot_files, self.job, self.end)
        self.runner.side_effect = ValueError
        self.assertRaises(ValueError, k.build_boot_files, self.job, self.end)
        self.run.assert_not_called()

    def test_same_deadline_and_tool_failure(self):
        def expire(*args, **kwargs):
            result = self.command(*args, **kwargs)
            clock.return_value = self.end
            return result

        with patch.object(time, "monotonic_ns", return_value=self.end - 1000) as clock:
            self.run.side_effect = expire
            self.assertRaises(TimeoutError, k.build_boot_files, self.job, self.end)
        self.run.assert_called_once()
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 1)
        self.assertRaises(ValueError, k.build_boot_files, self.job, self.end)
        self.assertEqual(list(self.job.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
