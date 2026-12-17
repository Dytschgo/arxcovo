"""Offline S6-08 checks. No Cargo, guest images, network or ELF tools."""
from contextlib import redirect_stdout
import gzip
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import re
import textwrap
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "publisher", Path(__file__).with_name("verify-linux-guest-publisher.py"))
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)
Refusal = publisher.release.Refusal
BINARY = "arxcovo-guest-publisher"
UNITS = (BINARY + ".service", BINARY + ".socket", "guest-resolv.conf")
FILES = (BINARY, *UNITS[:2], "probe.initramfs", "probe.kernel", UNITS[-1])
PIE = """  Class: ELF64
  Type: DYN (Position-Independent Executable file)
  Machine: Advanced Micro Devices X86-64
  LOAD 0x0000
  0x000000006ffffffb (FLAGS_1) Flags: NOW PIE
"""


class Workflow(unittest.TestCase):
    def test_parallel_pinned_build_audit_and_exact_upload(self):
        workflow = (publisher.release.ROOT / ".github/workflows/linux-release-package.yml").read_text()
        job = workflow.split("\n  publisher:\n")[1]
        self.assertNotIn("needs:", job)
        self.assertNotIn("secrets.", job)
        for setting in ("permissions:\n      contents: read", "timeout-minutes: 14", "runs-on: ubuntu-24.04",
                        "ref: ${{ github.sha }}", "persist-credentials: false",
                        "targets: x86_64-unknown-linux-musl", "CARGO_NET_OFFLINE: 'true'",
                        "compression-level: 0", "if-no-files-found: error", "retention-days: 30",
                        "name: linux-guest-publisher-${{ github.sha }}"):
            self.assertIn(setting, job)
        self.assertIn("0d21cd11933f49f7151b7c9dbb8cc3fddc8c8abe506434b850feecf41fc28a76  linux.tar.xz", job)
        steps = ["Refuse loader overrides", "actions/checkout@", "test_verify_linux_guest_publisher.py",
                 "cargo fetch --locked", "curl --disable --noproxy '*' --proto '=https'",
                 "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.101.tar.xz",
                 "sha256sum --check --strict", "tar --extract", "chroot --userspec=65534:65534",
                 "packaging/linux/guest-publisher/build.sh", "scripts/verify-linux-guest-publisher.py",
                 'mv "$1" "$RUNNER_TEMP/publisher"', "actions/upload-artifact@"]
        self.assertEqual(sorted(steps, key=job.index), steps)
        paths = re.findall(r"\${{ runner.temp }}/publisher/(\S+)", job)
        self.assertCountEqual(paths, [*FILES, "publisher.sha256"])
        code = textwrap.dedent(job.split("<<'PY'\n")[1].split("\n          PY")[0])
        for name in ("ld_preload", "LD_AUDIT", "DYLD_OTHER", "GLIBC_TUNABLES"):
            with patch.dict(os.environ, {name: ""}, clear=True), self.assertRaises(SystemExit):
                exec(code, {})


def member(name, mode, data=b"", uid=0):
    name = name.encode("ascii") + b"\0"
    values = (1, mode, uid, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)
    header = b"070701" + b"".join(b"%08x" % v for v in values) + name
    return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)


class Bundle(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = work / "artifacts"
        self.sysroot = work / "sysroot"
        source = work / "target/x86_64-unknown-linux-musl/release" / BINARY
        self.kernel = work / "kernel/arch/x86/boot/bzImage"
        self.config = work / "kernel/.config"
        self.out.mkdir()
        source.parent.mkdir(parents=True)
        self.kernel.parent.mkdir(parents=True)
        source.write_bytes(b"musl fixture")
        header = bytearray(4096)
        header[0x1fe:0x200] = b"\x55\xaa"
        header[0x202:0x206] = b"HdrS"
        header[0x236] = 1
        self.kernel.write_bytes(header)
        probe = publisher.SOURCE / "probe"
        self.config.write_bytes(b"CONFIG_X86_64=y\n" + (probe / "kernel.config").read_bytes())
        self.entries = [member(name, 0o40755) for name in
                        (".", "bin", "dev", "proc", "sys", "usr", "usr/bin")]
        for name in ("bin/ip", "bin/busybox", "usr/bin/python3"):
            path = self.sysroot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            path.chmod(0o755)
            self.entries.append(member("./" + name, 0o100755, path.read_bytes()))
        self.entries += [member("init", 0o100755, (probe / "init").read_bytes()),
                         member("probe.py", 0o100444, (probe / "probe.py").read_bytes())]
        self.trailer = member("TRAILER!!!", 0)
        self.archive = b"".join(self.entries) + self.trailer + bytes(64)
        self.write(BINARY, source.read_bytes())
        self.write("probe.kernel", header)
        self.write("probe.initramfs", gzip.compress(self.archive))
        for name in UNITS:
            self.write(name, (publisher.SOURCE / name).read_bytes())
        self.manifest = self.out / "publisher.sha256"
        self.rehash()
        if os.name == "nt":
            self.enterContext(patch.object(publisher, "permissions", side_effect=lambda path:
                0o644 if path.name == "__init__.py" else
                0o444 if path.parent == self.out and path.name != BINARY else 0o755))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.report = self.enterContext(patch.object(publisher.release, "report", return_value=PIE))
        self.log = self.enterContext(redirect_stdout(io.StringIO()))

    def write(self, name, data):
        path = self.out / name
        if path.exists():
            path.chmod(0o644)
        path.write_bytes(data)
        if os.name != "nt":
            path.chmod(0o755 if name == BINARY else 0o444)

    def rehash(self):
        self.manifest.write_bytes("".join(
            f"{hashlib.sha256((self.out / name).read_bytes()).hexdigest()}  {name}\n"
            for name in FILES).encode())

    def verify(self):
        publisher.verify(self.out, self.sysroot)

    def test_verified_exact_bundle_and_readelf_only(self):
        self.verify()
        self.report.assert_called_once_with("/usr/bin/readelf", "-W", "-h", "-l", "-d", self.out / BINARY)
        self.assertEqual(len(self.log.getvalue().splitlines()), 6)

    def test_empty_stdlib_package_marker_must_match_archive(self):
        name = "usr/lib/python3.12/package/__init__.py"
        marker = self.sysroot / name
        marker.parent.mkdir(parents=True)
        marker.touch()
        marker.chmod(0o644)
        dirs = [member(path, 0o40755) for path in ("usr/lib", "usr/lib/python3.12", "usr/lib/python3.12/package")]
        archive = b"".join([*self.entries, *dirs, member(name, 0o100644), self.trailer])
        self.write("probe.initramfs", gzip.compress(archive))
        self.rehash()
        self.verify()
        marker.write_bytes(b"changed")
        with self.assertRaisesRegex(Refusal, "wrong newc file"):
            self.verify()

    def test_all_top_level_files_must_still_be_nonempty(self):
        for name in (*FILES, "publisher.sha256"):
            original = (self.out / name).read_bytes()
            self.write(name, b"")
            with self.subTest(name=name), self.assertRaisesRegex(Refusal, "single bounded regular file"):
                self.verify()
            self.write(name, original)

    def test_static_pie_and_environment_required(self):
        with patch.dict(os.environ, {"LD_PRELOAD": ""}), self.assertRaises(Refusal):
            self.verify()
        self.report.assert_not_called()
        for bad in (PIE + "  INTERP\n", PIE + " (NEEDED) Shared library: [libc.so.6]\n",
                    PIE.replace("DYN", "EXEC"), PIE.replace("X86-64", "ARM"), PIE + " (RUNPATH)"):
            self.report.return_value = bad
            with self.assertRaises(Refusal):
                self.verify()

    def test_manifest_canonical_and_recomputed_for_all_files(self):
        canonical = self.manifest.read_bytes()
        for bad in (canonical[::-1], canonical + canonical, canonical[:-1], canonical.replace(b"  ", b" ")):
            self.manifest.write_bytes(bad)
            with self.assertRaises(Refusal):
                self.verify()
        self.manifest.write_bytes(canonical)
        for name in FILES:
            original = (self.out / name).read_bytes()
            self.write(name, original + b"x")
            with self.assertRaisesRegex(Refusal, "sha256 mismatch"):
                self.verify()
            self.write(name, original)
        self.report.assert_not_called()

    def test_rehashed_substitutions_and_missing_kernel_drivers(self):
        for name in (BINARY, *UNITS, "probe.kernel"):
            original = (self.out / name).read_bytes()
            self.write(name, original + b"x")
            self.rehash()
            with self.subTest(name=name), self.assertRaises(Refusal):
                self.verify()
            self.write(name, original)
        self.rehash()
        self.config.write_bytes(self.config.read_bytes().replace(b"CONFIG_VIRTIO_NET=y", b""))
        with self.assertRaisesRegex(Refusal, "kernel settings"):
            self.verify()

    def test_wrong_kernel_even_with_matching_build(self):
        data = self.kernel.read_bytes().replace(b"HdrS", b"nope")
        self.kernel.write_bytes(data)
        self.write("probe.kernel", data)
        self.rehash()
        with self.assertRaisesRegex(Refusal, "boot image"):
            self.verify()

    def test_archive_must_match_private_sysroot_and_reviewed_scripts(self):
        for bad in (self.archive[:-200], self.archive.replace(b"bin/ip\0", b"../bad\0"),
                    self.archive.replace(b"#!/bin", b"#!/bad"), self.archive.replace(b"import errno", b"import other"),
                    self.entries[-1] + self.archive, self.archive + b"extra",
                    b"".join(self.entries[:-1]) + self.trailer,
                    self.archive.replace(self.entries[7], member("bin/ip", 0o120755, b"bin/ip")),
                    self.archive.replace(self.entries[7], member("bin/ip", 0o100755, b"bin/ip", uid=1))):
            self.write("probe.initramfs", gzip.compress(bad))
            self.rehash()
            with self.assertRaises(Refusal):
                self.verify()
        for bad in (gzip.compress(self.archive)[:-1], gzip.compress(self.archive) + gzip.compress(b"x")):
            self.write("probe.initramfs", bad)
            self.rehash()
            with self.assertRaises(Refusal):
                self.verify()
        self.assertEqual(self.log.getvalue(), "")

    def test_changed_during_verification_extra_files_and_bad_modes(self):
        def change(*args):
            self.write(BINARY, b"replacement")
            self.rehash()
            return PIE

        self.report.side_effect = change
        with self.assertRaisesRegex(Refusal, "changed during"):
            self.verify()
        with patch.object(publisher, "permissions", return_value=0o777), self.assertRaisesRegex(Refusal, "mode"):
            self.verify()
        (self.out / "extra").touch()
        with self.assertRaisesRegex(Refusal, "bundle contents"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
