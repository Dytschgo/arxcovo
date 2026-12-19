"""Offline fixtures for the trace guest builder. No host tools or VM required."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location(
    "trace_image", Path(__file__).with_name("build-linux-trace-guest-image.py"))
image = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image)


# Exact slice contents from Arch's systemd-262.1-1-x86_64 package.
SYSTEMD_LICENSE_HEADER = b"""#  SPDX-License-Identifier: LGPL-2.1-or-later
#
#  This file is part of systemd.
#
#  systemd is free software; you can redistribute it and/or modify it
#  under the terms of the GNU Lesser General Public License as published by
#  the Free Software Foundation; either version 2.1 of the License, or
#  (at your option) any later version.

"""
SYSTEMD_SLICE_FILES = {
    r"usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice": SYSTEMD_LICENSE_HEADER + b"""[Unit]
Description=Encrypted Volume Units Service Slice
Documentation=man:systemd-cryptsetup@.service(8)
DefaultDependencies=no
""",
    r"usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice": SYSTEMD_LICENSE_HEADER + b"""[Unit]
Description=Console Output Muting Service Slice
Documentation=man:systemd-mute-console(8)

[Slice]
# Serialize requests to mute the console.
ConcurrencySoftMax=1
""",
    r"usr/lib/systemd/system/system-systemd\x2dveritysetup.slice": SYSTEMD_LICENSE_HEADER + b"""[Unit]
Description=Verity Protection Service Slice
Documentation=man:systemd-cryptsetup@.service(8)
DefaultDependencies=no
""",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def facts(path):
    data = path.read_bytes()
    return {"size": len(data), "sha256": sha(data)}


def package(name, version, entries):
    data = io.BytesIO()
    metadata = f"pkgname = {name}\npkgver = {version}\narch = x86_64\n".encode()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for path, content in [(".PKGINFO", metadata), *entries]:
            info = path if isinstance(path, tarfile.TarInfo) else tarfile.TarInfo(path)
            info.mode = 0o755
            if isinstance(content, str):
                info.type = tarfile.SYMTYPE
                info.linkname = content
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return data.getvalue()


class Host:
    def __init__(self):
        self.calls = []
        self.executables = []
        self.members = {}
        self.sample = b"ARX_CLOCK 3.42 33.42\r\n"
        self.notes = b"Build ID: " + b"12" * 20

    def __call__(self, tool, *args, cwd=None, timeout=30, executable=None):
        self.calls.append((tool, args, timeout))
        if executable:
            self.executables.append((tool, executable))
        if len(args) == 1:
            return f"{tool} 1.2\n".encode()
        if tool == "readelf":
            return self.notes if args[0] == "-nW" else b"[17] .debug_info PROGBITS"
        if tool == "zstd":
            # The package fixture is an uncompressed tar.
            shutil.copyfile(cwd / args[1], cwd / args[-1])
        elif tool == "fakeroot":
            if "bsdtar" in args:
                with tarfile.open(cwd / "root.tar") as tree:
                    for member in tree:
                        data = tree.extractfile(member).read() if member.isreg() else None
                        self.members[member.name] = (member, data)
            else:
                with (cwd / args[-1]).open("r+b") as output:
                    output.write(b"mock ext4")
        elif tool == "qemu-img":
            with (cwd / args[-2]).open("xb") as output:
                output.truncate(int(args[-1][:-1]) * image.MIB)
        elif tool == "gpgv":
            if args[-2].read_bytes() != b"signed":
                raise image.Refused("bad signature")
        elif tool == image.QEMU:
            return self.sample
        else:
            raise AssertionError(tool)
        return b""


class TraceImage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root / "inputs"
        self.base.mkdir()
        self.out = self.root / "out"
        self.manifest = self.root / "pins.json"
        self.tool = self.root / "mock"
        self.tool.write_bytes(b"tool")
        self.tool.chmod(0o755)
        self.host = Host()
        self.start(patch.object(image.os, "geteuid", return_value=1234, create=True))
        self.start(patch.object(image.sys, "platform", "linux"))
        self.which = self.start(patch.object(image.shutil, "which", return_value=str(self.tool)))
        self.start(patch.object(image, "run", self.host))
        self.start(patch.object(image, "GENERATOR_SHA", sha(b"generator")))
        self.start(patch.object(image, "MIB", 1024))  # tiny synthetic disk files
        self.doc = {"schema_version": 1, "snapshot": "2026/10/22", "packages": {},
                    "kernel": {}, "build_id": "12" * 20}
        for name in ("vmlinux", "vmlinuz", "initramfs"):
            self.put("kernel", name, name.encode())
        self.arch("filesystem", "2025.10.12-1", [(image.GENERATOR, b"generator"),
                                                ("bin", "usr/bin"), ("usr/lib64", "lib")])
        self.arch("systemd", "262.1-1", [("usr/lib/systemd/systemd", b"systemd")])
        self.arch("systemd-libs", "262.1-1")
        self.arch("util-linux", "1-1", [("usr/lib/systemd/system/fstrim.service", b"stock")])
        self.arch("bash", "1-1", [("usr/bin/bash", b"bash")])
        self.arch("coreutils", "1-1", [("usr/bin/sleep", b"sleep")])
        for index in range(25 - len(self.doc["packages"])):
            self.arch(f"fixture{index}", "1-1")

    def start(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def put(self, field, name, data):
        (self.base / name).write_bytes(data)
        self.doc.setdefault(field, {})[name] = sha(data)

    def arch(self, name, version, entries=()):
        self.put("packages", f"{name}-{version}-x86_64.pkg.tar.zst", package(name, version, entries))

    def release(self):
        lines = []
        for name in ("arxcovo-b1", "arx-lookup", "arxd"):
            self.put("release", name, name.encode())
            lines.append(f"{sha(name.encode())}  {name}\n")
        self.put("release", "release.sha256", "".join(lines).encode())

    def invoke(self, *args, error=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = image.main(list(map(str, args)))
        self.assertEqual(status, 1 if error else 0, err.getvalue())
        self.assertNotIn(str(self.root), err.getvalue())
        if error:
            self.assertIn(error, err.getvalue())
        else:
            return json.loads(out.getvalue())

    def execute(self, *args, error=None):
        data = json.dumps(self.doc).encode()
        self.manifest.write_bytes(data)
        return self.invoke("--manifest", self.manifest, "--manifest-sha256", sha(data),
                           *args, error=error)

    def build(self, error=None, out=None):
        self.execute("--out-dir", out or self.out, "--root-mib", 128, "--workspace-mib", 32,
                     "--golden-mib", 2, error=error)
        if error and not out:
            self.assertFalse((self.out / "manifest.json").exists())

    def test_refuse_root_before_tools_or_io(self):
        with patch.object(image.os, "geteuid", return_value=0):
            self.invoke("--check-tools", error="non-root")
        self.which.assert_not_called()

    def test_preflight(self):
        self.assertEqual(set(self.invoke("--check-tools")), {*image.TOOLS, "gpgv"})
        self.which.side_effect = lambda tool, path: None if tool == "mkfs.ext4" else self.tool
        self.execute("--verify-inputs", error="missing required host tool: mkfs.ext4")

    def test_verify_and_build_without_qemu(self):
        self.which.side_effect = lambda tool, path: None if tool.startswith("qemu") else self.tool
        self.assertEqual(self.execute("--verify-inputs")["status"], "inputs checked")
        self.assertFalse(any(call.args[0].startswith("qemu") for call in self.which.call_args_list))
        self.build()
        self.assertEqual((self.out / "golden.raw").read_bytes(), bytes(2 * image.MIB))
        self.assertFalse(any(tool.startswith("qemu") for tool, _, _ in self.host.calls))
        self.probe("--dry-run", error="missing required host tool: qemu-system-x86_64")

    def test_private_qemu_and_firmware(self):
        self.which.side_effect = lambda tool, path: None if tool.startswith("qemu") else self.tool
        self.execute("--out-dir", self.out, "--qemu-img-bin", self.tool)
        self.assertEqual(self.host.executables, [("qemu-img", self.tool)] * 4)
        with patch.object(image, "memory_guard"), patch.object(image.time, "monotonic",
                                                             side_effect=[0, 32]):
            self.probe("--qemu-bin", self.tool, "--firmware-dir", self.root)
        self.assertEqual(self.host.executables[-2:], [(image.QEMU, self.tool)] * 2)
        command = self.host.calls[-1][1]
        self.assertEqual(command[command.index("-L") + 1], self.root)

    def test_unsafe_qemu_paths(self):
        for flag in ("--qemu-bin", "--qemu-img-bin", "--firmware-dir"):
            self.invoke("--check-tools", flag, "relative", error="unsafe path")
            self.invoke("--check-tools", flag, self.base / ".." / "mock", error="unsafe path")
        self.invoke("--check-tools", "--firmware-dir", self.tool, error="expected directory")
        with patch.object(image.os, "access", return_value=False):
            self.invoke("--check-tools", "--qemu-bin", self.tool, error="not executable")
        self.which.assert_not_called()

    def test_verify_only_and_approved_digest(self):
        self.assertEqual(self.execute("--verify-inputs")["status"], "inputs checked")
        self.assertFalse(self.out.exists())
        self.assertFalse(any(tool == "zstd" and len(args) > 1 for tool, args, _ in self.host.calls))
        self.invoke("--verify-inputs", "--manifest", self.manifest,
                    "--manifest-sha256", sha(b"other"), error="manifest SHA-256")
        self.host.notes = b"Build ID: " + b"ab" * 20
        self.execute("--verify-inputs", error="build ID")

    def test_duplicate_json_and_held_versions(self):
        data = b'{"packages":{},"packages":{}}'
        self.manifest.write_bytes(data)
        self.invoke("--verify-inputs", "--manifest", self.manifest, "--manifest-sha256",
                    sha(data), error="duplicate JSON")
        filename = next(name for name in self.doc["packages"] if name.startswith("systemd-262"))
        self.doc["packages"][filename.replace("262", "261")] = self.doc["packages"].pop(filename)
        self.execute("--verify-inputs", error="held Arch version")

    def test_package_and_kernel_integrity_before_use(self):
        self.release()
        for field in ("kernel", "packages", "release"):
            for name in self.doc[field]:
                with self.subTest(name=name):
                    pin = self.doc[field][name]
                    self.doc[field][name] = sha(b"wrong")
                    self.execute("--verify-inputs", error="SHA-256 mismatch")
                    self.doc[field][name] = pin
        self.assertFalse(any(len(args) > 1 for _, args, _ in self.host.calls))
        self.doc["packages"][next(iter(self.doc["packages"]))] = ""
        self.execute("--verify-inputs", error="invalid SHA-256")

    def test_extra_missing_or_unlisted_packages(self):
        extra = self.base / "unknown-1-1-any.pkg.tar.zst"
        extra.write_bytes(b"extra")
        self.execute("--verify-inputs", error="unexpected input")
        extra.unlink()
        (self.base / next(iter(self.doc["packages"]))).unlink()
        self.execute("--verify-inputs", error="missing")

    def test_approved_guest_closure_bounds(self):
        packages = self.doc["packages"]
        self.assertEqual(len(packages), 25)
        self.execute("--verify-inputs")
        self.doc["packages"] = {}
        self.execute("--verify-inputs", error="1 to 512")
        self.doc["packages"] = packages
        for index in range(512 - len(packages)):
            packages[f"dep{index}-1-1-any.pkg.tar.zst"] = sha(b"dep")
        self.doc["signatures"] = {"arch.gpg": sha(b"key"),
                                  **{name + ".sig": sha(b"sig") for name in packages}}
        data = json.dumps(self.doc).encode()
        self.manifest.write_bytes(data)
        doc, _ = image.approved(self.manifest, sha(data))
        self.assertEqual(len(image.pins(doc)), 512 * 2 + 1 + len(image.KERNEL))
        packages["one-more-1-1-any.pkg.tar.zst"] = sha(b"extra")
        self.execute("--verify-inputs", error="1 to 512")

    def test_epoch_only_in_package_version(self):
        # NTFS cannot store these filenames. Check both pins and .PKGINFO
        # against archive bytes under a fixed, local temporary name.
        archive = self.root / "package.tar"
        for name, version in (("zlib", "1:1.3.1-2"), ("lz4", "1:1.10.0-2")):
            filename = f"{name}-{version}-x86_64.pkg.tar.zst"
            data = package(name, version, [])
            self.doc["packages"][filename] = sha(data)
            self.assertIn(filename, image.pins(self.doc))
            archive.write_bytes(data)
            image.RootArchive(None).package(filename, archive, image.MIB)
        for bad in ("zl:ib-1-2-any", "zlib-a:1-2-any", "zlib-1:1:1-2-any", "zlib-1-2:3-any",
                    "../zlib-1-2-any", r"..\zlib-1-2-any", "zlib-1-2-x86:64"):
            with self.subTest(bad=bad):
                self.assertIsNone(image.PACKAGE.fullmatch(bad + ".pkg.tar.zst"))
        self.doc["packages"]["zlib-1.3.1-2-x86_64.pkg.tar.zst"] = sha(b"duplicate")
        with self.assertRaisesRegex(image.Refused, "duplicate package"):
            image.pins(self.doc)

    def test_keyring_and_all_signatures_required(self):
        self.put("signatures", "arch.gpg", b"keyring")
        self.execute("--verify-inputs", error="pin set")
        for name in self.doc["packages"]:
            self.put("signatures", name + ".sig", b"signed")
        self.execute("--verify-inputs")
        calls = [args for tool, args, _ in self.host.calls if tool == "gpgv" and len(args) > 1]
        self.assertEqual(len(calls), len(self.doc["packages"]))
        for flag, keyring, sig, package_file in calls:
            self.assertEqual((flag, keyring), ("--keyring", self.base / "arch.gpg"))
            self.assertEqual(sig.name, package_file.name + ".sig")
        self.put("signatures", sig.name, b"bad")
        self.build(error="bad signature")
        self.assertFalse(self.host.members)

    def test_release_manifest_must_match(self):
        self.release()
        self.put("release", "release.sha256", b"inconsistent")
        self.execute("--verify-inputs", error="inconsistent release")

    def test_output_and_pin_path_refusals(self):
        self.build(out=self.root / "inputs" / ".." / "out", error="unsafe")
        self.build(out=Path("relative") / "out", error="unsafe")
        self.build(out=self.base, error="filesystem failure")
        value = self.doc["packages"].popitem()[1]
        self.doc["packages"]["../escape-1-1-any.pkg.tar.zst"] = value
        self.execute("--verify-inputs", error="invalid or duplicate")
        self.assertFalse(self.out.exists())

    def test_no_symlink_or_reparse_parent(self):
        # Simulate links even on Windows without CreateSymbolicLink privilege.
        original = Path.lstat
        for mode, attrs in ((stat.S_IFLNK, 0), (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            def linked(path):
                if path == self.base:
                    return type("Info", (), {"st_mode": mode, "st_file_attributes": attrs})
                return original(path)
            with patch.object(Path, "lstat", linked):
                self.execute("--verify-inputs", error="symlink or reparse")
                self.build(out=self.base / "out", error="symlink or reparse")
                for flag in ("--qemu-bin", "--qemu-img-bin", "--firmware-dir"):
                    self.invoke("--check-tools", flag, self.base, error="symlink or reparse")

    def test_archive_path_and_hygiene_refusals(self):
        cases = [
            ([("../escape", b"bad")], "unsafe archive"),
            ([("/etc/file", b"bad")], "unsafe archive"),
            ([(r"usr/lib/systemd/system/other\x2d.slice", b"bad")], "unsafe archive path"),
            ([(r"foo\bar", b"bad")], "unsafe archive path"),
            ([("link", "../escape")], "escaping guest link"),
            ([("bin/write", b"bad")], "non-directory"),
            ([("etc/arxcovo/arxd.json", b"{}")], "configuration forbidden"),
            ([("etc/arxcovo-cluster/cluster.json", b"{}")], "configuration forbidden"),
            ([("etc/systemd/system/getty@tty1.service.d/autologin.conf", b"bad")], "forbidden"),
            ([("etc/systemd/system/getty@tty1.service", b"override")], "login override"),
            ([("etc/systemd/system/fstrim.timer", b"bad")], "duplicate guest path"),
        ]
        for index, (entries, error) in enumerate(cases):
            with self.subTest(entries=entries):
                self.arch("fixture0", "1-1", entries)
                self.build(out=self.root / f"out{index}", error=error)
        self.assertFalse(self.host.members)

    def test_pinned_systemd_slices(self):
        self.assertEqual(image.SYSTEMD_SLICES,
                         {name: sha(data) for name, data in SYSTEMD_SLICE_FILES.items()})
        for name in SYSTEMD_SLICE_FILES:
            self.assertEqual(image.guest_path(name).as_posix(), name)
        self.arch("systemd", "262.1-1", [("usr/lib/systemd/systemd", b"systemd"),
                                        *SYSTEMD_SLICE_FILES.items()])
        self.build()
        for name, data in SYSTEMD_SLICE_FILES.items():
            with self.subTest(name=name):
                info, extracted = self.host.members[name]
                self.assertTrue(info.isreg())
                self.assertEqual(extracted, data)

    def test_systemd_slice_digest_mismatch(self):
        name, data = next(iter(SYSTEMD_SLICE_FILES.items()))
        self.arch("systemd", "262.1-1", [(name, b"!" + data[1:])])
        self.build(error="systemd slice digest mismatch")

    def test_systemd_slice_from_other_package(self):
        self.arch("fixture0", "1-1", [next(iter(SYSTEMD_SLICE_FILES.items()))])
        self.build(error="unexpected systemd slice")

    def test_systemd_slice_type_and_size_refusals(self):
        name = next(iter(SYSTEMD_SLICE_FILES))
        for kind, data in ((tarfile.SYMTYPE, b""), (tarfile.LNKTYPE, b""),
                           (tarfile.DIRTYPE, b""), (tarfile.REGTYPE, bytes(1025))):
            with self.subTest(kind=kind):
                info = tarfile.TarInfo(name)
                info.type = kind
                if info.issym() or info.islnk():
                    info.linkname = "usr/lib/systemd/systemd"
                self.arch("systemd", "262.1-1", [("usr/lib/systemd/systemd", b"systemd"),
                                                (info, data)])
                self.build(out=self.root / f"slice-{kind.hex()}", error="unexpected systemd slice")
        self.assertFalse(self.host.members)

    def test_systemd_slice_link_target_refusals(self):
        entry = next(iter(SYSTEMD_SLICE_FILES.items()))
        for kind, error in ((tarfile.SYMTYPE, "invalid guest link"),
                            (tarfile.LNKTYPE, "unsafe hard link")):
            with self.subTest(kind=kind):
                info = tarfile.TarInfo("usr/lib/systemd/system/alias.slice")
                info.type = kind
                info.linkname = entry[0]
                self.arch("systemd", "262.1-1", [entry, (info, b"")])
                self.build(out=self.root / f"link-{kind.hex()}", error=error)
        self.assertFalse(self.host.members)

    def test_metadata_and_generator(self):
        self.put("packages", "fixture0-1-1-x86_64.pkg.tar.zst", package("other", "1-1", []))
        self.build(out=self.root / "bad", error="identity mismatch")
        self.arch("fixture0", "1-1")
        self.arch("filesystem", "2025.10.12-1", [(image.GENERATOR, b"other")])
        self.build(error="10-arch digest")

    def test_image_bundle(self):
        self.release()
        self.build()
        report = json.loads((self.out / "manifest.json").read_bytes())
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["pin_manifest"], facts(self.manifest))
        self.assertEqual(report["inputs"], {p.name: facts(p) for p in self.base.iterdir()})
        self.assertEqual(report["outputs"], {p.name: facts(p) for p in self.out.iterdir()
                                             if p.name != "manifest.json"})
        self.assertEqual(set(report["outputs"]), {"root.ext4", "workspace.ext4", "golden.raw",
                                                  "vmlinux", "vmlinuz", "initramfs"})
        self.assertEqual(report["outputs"]["golden.raw"]["size"], 2 * image.MIB)
        self.assertEqual(report["outputs"]["workspace.ext4"]["size"], 32 * image.MIB)
        self.assertEqual(report["tools"]["mkfs.ext4"], {**facts(self.tool), "version": "mkfs.ext4 1.2"})
        members = self.host.members
        self.assertFalse(any("cluster" in name or name.endswith("arxd.json") for name in members))
        self.assertTrue(all(info.mtime == image.EPOCH for info, _ in members.values()))
        for name in ("getty.target", "serial-getty@.service", "fstrim.timer"):
            mask = members["etc/systemd/system/" + name][0]
            self.assertTrue(mask.issym())
            self.assertEqual(mask.linkname, "/dev/null")
        self.assertEqual(members["usr/lib/systemd/system/fstrim.service"][1], b"stock")
        self.assertEqual(members["etc/locale.conf"][1], b"LANG=en_US.UTF-8\n")
        for name in (*image.RELEASE, "release.sha256"):
            info, data = members["opt/arxcovo-release/" + name]
            self.assertEqual(data, (self.base / name).read_bytes())
            self.assertEqual(info.mode, 0o644 if name == "release.sha256" else 0o755)
        fs = [args for tool, args, _ in self.host.calls if tool == "fakeroot" and "-d" in args]
        self.assertEqual(len(fs), 1)
        self.assertIn("verity", fs[0])
        self.assertTrue(all(tool in (*image.TOOLS, "qemu-img") for tool, _, _ in self.host.calls))
        tar = [args for tool, args, _ in self.host.calls if tool == "fakeroot" and "bsdtar" in args]
        self.assertEqual(tar[0][tar[0].index("-xpf") + 1], "./root.tar")

    def probe(self, *extra, error=None):
        return self.invoke("--measure-overhead", "--out-dir", self.out,
                           "--image-manifest-sha256", facts(self.out / "manifest.json")["sha256"],
                           "--emulator-overhead-mib", 256, *extra, error=error)

    def test_timing_includes_cold_idle_and_is_bounded(self):
        self.build()
        with patch.object(image, "memory_guard") as guard:
            self.probe("--dry-run")
            guard.assert_not_called()
            with patch.object(image.time, "monotonic", side_effect=[0, 120, 0, 121]):
                result = self.probe()
                self.assertEqual(result["projected_seconds"], 3600)
                self.probe(error="exceeds wall-clock budget")
            self.assertEqual(guard.call_count, 2)
            with patch.object(image.time, "monotonic", side_effect=[0, 0, 0, 35, 0, 35, 0, 35]):
                self.probe(error="invalid timing")
                self.host.sample *= 2
                self.probe(error="invalid timing")
                self.host.sample = b"no sample"
                self.probe(error="invalid timing")
                self.host.sample = b"ARX_CLOCK 0.00 99.00\n"
                self.probe(error="unexpected guest")
        samples = [(args, timeout) for tool, args, timeout in self.host.calls
                   if tool == image.QEMU and len(args) > 1]
        self.assertEqual(len(samples), 6)
        for args, timeout in samples:
            self.assertEqual(timeout, 180)
            self.assertIn("tcg", args)
            self.assertEqual(args[args.index("-smp") + 1], "1")
            self.assertIn("snapshot=on", args[args.index("-drive") + 1])
            cmdline = args[args.index("-append") + 1].split()
            self.assertIn("nokaslr", cmdline)
            self.assertIn("systemd.firstboot=no", cmdline)

    def test_tampered_boot_media(self):
        self.build()
        (self.out / "vmlinuz").chmod(0o600)
        (self.out / "vmlinuz").write_bytes(b"changed")
        self.probe("--dry-run", error="changed boot media")

    def test_memory_guard(self):
        for available in (b"", b"MemAvailable: 1 kB\n"):
            with patch("builtins.open", return_value=io.BytesIO(available)):
                with self.assertRaisesRegex(image.Refused, "reserve"):
                    image.memory_guard(256)
        with patch("builtins.open", return_value=io.BytesIO(b"MemAvailable: 22020096 kB\n")):
            image.memory_guard(256)


class ToolFailures(unittest.TestCase):
    def test_guest_console_limits_kill_the_process(self):
        for ready, expected in (([], "timed out"), ([True], "limit exceeded")):
            with self.subTest(ready=ready):
                child = MagicMock()
                child.poll.return_value = None
                with patch.object(subprocess, "Popen") as popen, \
                        patch.object(image.selectors, "DefaultSelector") as selector, \
                        patch.object(image.os, "read", return_value=b"x" * 65536):
                    popen.return_value.__enter__.return_value = child
                    selector.return_value.__enter__.return_value.select.return_value = ready
                    with self.assertRaisesRegex(image.Refused, expected):
                        image.serial_sample([image.QEMU], None, {}, 10)
                    child.kill.assert_called_once()

    def test_timeout_and_exit_do_not_leak_output(self):
        for exc in (subprocess.TimeoutExpired(image.QEMU, 1),
                    subprocess.CalledProcessError(1, image.QEMU, output=b"private")):
            with patch.object(subprocess, "run", side_effect=exc):
                with self.assertRaisesRegex(image.Refused, "^qemu-system-x86_64 failed or timed out$"):
                    image.run(image.QEMU, "--version")


if __name__ == "__main__":
    unittest.main()
