"""The Proof 3 root tree, the verbatim unit and the debugfs readback, offline."""

import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pinned  # noqa: E402
import rootfs  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
ELF = b"\x7fELF\x02\x01" + b"\0" * 58
BINARIES = {path: ELF + path.encode() for path in rootfs.BINARIES}
BINARIES[rootfs.MANIFEST] = "".join(
    f"{hashlib.sha256(BINARIES[path]).hexdigest()}  {name}\n" for name, path in rootfs.RELEASE).encode()
PACKAGE_FILES = {"usr/lib/systemd/systemd": b"pid1", "bin/sh": b"sh", "usr/bin/busctl": b"busctl"}
FAKE_PACKAGES = {"systemd=259.5-0ubuntu3": (1, "0" * 64, {
    name: ("./" + name, len(data), hashlib.sha256(data).hexdigest()) for name, data in PACKAGE_FILES.items()})}


def build_tar():
    stream = io.BytesIO()
    rootfs.root_tar(stream, dict(PACKAGE_FILES), rootfs.entries(BINARIES), time.monotonic_ns() + 60_000_000_000)
    return stream.getvalue()


def _parent(name):
    parent = str(PurePosixPath(name).parent)
    return "" if parent == "." else parent


class FakeDebugfs:
    """Answer `ls -p` and `cat` from a tar, like stock debugfs on its image."""

    def __init__(self, data):
        self.files, self.dirs = {}, {"": (stat.S_IFDIR | 0o755)}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if member.isdir():
                    self.dirs[member.name] = stat.S_IFDIR | member.mode
                else:
                    self.files[member.name] = (stat.S_IFREG | member.mode, archive.extractfile(member).read())
        self.dirs["lost+found"] = stat.S_IFDIR | 0o700

    def __call__(self, command):
        verb, path = command.split(" ", 1) if command.startswith("cat ") else command.rsplit(" ", 1)
        path = path.lstrip("/")
        if verb == "cat":
            return self.files[path][1]
        lines = [f"/2/{self.dirs[path]:o}/0/0/.//", f"/2/{stat.S_IFDIR | 0o755:o}/0/0/..//"]
        for name, mode in self.dirs.items():
            if name and _parent(name) == path:
                lines.append(f"/3/{mode:o}/0/0/{PurePosixPath(name).name}//")
        for name, (mode, content) in self.files.items():
            if _parent(name) == path:
                lines.append(f"/4/{mode:o}/0/0/{PurePosixPath(name).name}/{len(content)}/")
        return "\n".join(lines).encode("ascii") + b"\n"


class Units(unittest.TestCase):
    def test_service_unit_and_dropin_are_verbatim_packaging_bytes(self):
        units = rootfs.units()
        self.assertEqual(units["etc/systemd/system/arxd.service"],
                         (ROOT / "packaging/linux/arxd.service").read_bytes())
        self.assertEqual(units["etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf"],
                         (ROOT / "packaging/linux/50-arxcovo-standard-rights.conf").read_bytes())
        self.assertEqual([p[1] for p in rootfs.PINS.values()], [641, 146, 882, 196])
        for name, (source, *values) in rootfs.PINS.items():
            self.assertEqual(units[name], (rootfs.PACKAGING / source).read_bytes())
            pin = tuple(values)
            self.assertEqual((len(units[name]), hashlib.sha256(units[name]).hexdigest()), pin)

    def test_a_changed_unit_refuses_staging(self):
        for path, (source, size, _) in rootfs.PINS.copy().items():
            with patch.dict(rootfs.PINS, {path: (source, size, "0"*64)}), self.assertRaises(ValueError):
                rootfs.units()

    def test_unit_is_never_enabled_and_the_driver_owns_the_port(self):
        units = rootfs.units()
        target = units["etc/systemd/system/default.target"].decode("ascii")
        self.assertNotIn("arxd", target)
        self.assertIn("Requires=arx-entry-proof.socket arx-entry-proof.service", target)
        names = set(units)
        self.assertFalse(any("wants" in n or "requires" in n for n in names))
        socket_unit = units["etc/systemd/system/arx-entry-proof.socket"].decode("ascii")
        self.assertIn("ListenSpecial=/dev/vport0p1\n", socket_unit)
        service = units["etc/systemd/system/arx-entry-proof.service"].decode("ascii")
        for line in ("StandardInput=socket", "SuccessAction=poweroff-force", "FailureAction=poweroff-force",
                     "ExecStart=/usr/libexec/arxcovo-proof/entry-driver", "Restart=no"):
            self.assertIn(line + "\n", service)
        unit = units[rootfs.UNIT].decode("ascii")
        self.assertIn("ExecStart=/usr/local/libexec/arxcovo/arxd service run --unit-abi=d2-2", unit)
        self.assertIn("ExecStopPost=/usr/local/libexec/arxcovo/arxd service stop-cleanup --unit-abi=d2-2", unit)
        self.assertNotIn("RestartMode", unit)
        # M1 packaging (ADR 0101): four delegated controllers, one supervisor
        # subgroup and no listener descriptor store, within the d2-2 unit ABI.
        self.assertEqual([line for line in unit.splitlines() if line.startswith("Delegate")],
                         ["Delegate=cpu cpuset memory pids", "DelegateSubgroup=supervisor"])
        self.assertNotIn("FileDescriptorStore", unit)

    def test_driver_pins_the_service_in_pid1_without_pulling_it_in(self):
        # PID 1 collects an unreferenced inactive unit; the driver's ordering
        # edge is the only reference, and it neither enables nor starts it.
        service = rootfs.DRIVER_SERVICE.decode("ascii")
        head, _, body = service.partition("[Service]\n")
        self.assertTrue(head.startswith("[Unit]\n"))
        self.assertIn("Before=arxd.service\n", head.splitlines(keepends=True))
        self.assertEqual([line for line in service.splitlines() if "arxd" in line], ["Before=arxd.service"])
        for directive in ("Wants", "Requires", "Requisite", "BindsTo", "PartOf", "Upholds", "OnSuccess",
                          "OnFailure", "PropagatesReloadTo", "PropagatesStopTo", "StopPropagatedFrom"):
            self.assertFalse(any(line.startswith(directive + "=") and "arxd" in line
                                 for line in service.splitlines()), directive)
        self.assertIn("Type=exec\n", body)  # No pending start job for arxd.service to order behind.
        units = rootfs.units()
        for name in ("etc/systemd/system/arx-entry-proof.socket", "etc/systemd/system/default.target"):
            self.assertNotIn(b"arxd", units[name], name)
        # The packaged unit itself stays byte for byte, with no reverse edge.
        packaged = (ROOT / "packaging/linux/arxd.service").read_bytes()
        self.assertEqual(units[rootfs.UNIT], packaged)
        self.assertEqual((len(packaged), hashlib.sha256(packaged).hexdigest()), rootfs.PINS[rootfs.UNIT][1:])
        self.assertNotIn(b"arx-entry-proof", packaged)

    def test_config_is_ordinary_standard_rights_without_secrets(self):
        self.assertNotIn(b"arx-entry-proof\"", rootfs.SERVICE_CONFIG.replace(b'"principal":"arx-entry-proof"', b""))
        self.assertIn(b'"rights":"standard"', rootfs.SERVICE_CONFIG)
        self.assertIn(b'"identity":"1061"', rootfs.SERVICE_CONFIG)
        self.assertIn(b"fixture:x:1061:", pinned.account_images.PASSWD)


    def test_locked_lookup_and_bound_owner(self):
        config = json.loads(rootfs.SERVICE_CONFIG)
        self.assertNotIn("build_account", config)
        self.assertEqual(config["owner"], {"identity": "1061", "linux_account": {
            "login": "fixture", "primary_gid": 1072}})
        tree = FakeDebugfs(build_tar())
        self.assertIn("work", tree.dirs)
        self.assertIn(b"arx-lookup:x:982:982::/nonexistent:/usr/sbin/nologin", tree("cat /etc/passwd"))
        self.assertIn(b"arx-lookup:!:::::::", tree("cat /etc/shadow"))
        self.assertFalse(any("arx-lookup.service.d" in n for n in tree.files))
        for name in ("dbus.service", "dbus.socket", "systemd-userdbd.service", "systemd-userdbd.socket"):
            self.assertEqual(rootfs.DRIVER_SERVICE.count(name.encode()), 2)


class Tree(unittest.TestCase):
    def test_manifest_is_canonical_last_and_bounded(self):
        manifest = BINARIES[rootfs.MANIFEST]
        self.assertEqual(rootfs.file_mode(rootfs.MANIFEST), 0o644)
        with tarfile.open(fileobj=io.BytesIO(build_tar())) as archive:
            self.assertEqual(archive.getnames()[-1], rootfs.MANIFEST)
        for broken in (manifest.rstrip(), manifest.replace(b"  ", b" "), manifest + b"x",
                       b"".join(reversed(manifest.splitlines(True))), b"x"*513):
            with self.assertRaises(ValueError):
                rootfs.entries(BINARIES | {rootfs.MANIFEST: broken})
        with patch.object(rootfs, "MAX_EXECUTABLES", 100), self.assertRaisesRegex(ValueError, "over bound"):
            rootfs.entries(BINARIES)

    def test_ext4_fit_is_verified_from_stats(self):
        stats = (b"Filesystem magic number:  0xEF53\nBlock count: 65536\nBlock size: 4096\n"
                 b"Free blocks: 1234\nInode count: 8192\nFree inodes: 100\n")
        self.assertEqual(rootfs.fit(lambda command: stats)["used_bytes"], (65536-1234)*4096)
        for old, new in ((b"EF53", b"EF51"), (b"65536", b"65535"), (b"1234", b"65537"),
                         (b"8192", b"99"), (b"4096", b"4096\nBlock size: 4096")):
            with self.assertRaises(ValueError):
                rootfs.fit(lambda command: stats.replace(old, new))

    def test_modes(self):
        for name in rootfs.BINARIES:
            self.assertEqual(rootfs.file_mode(name), 0o555)
        self.assertEqual(rootfs.file_mode(rootfs.CONFIG), 0o600)
        self.assertEqual(rootfs.file_mode(rootfs.UNIT), 0o444)
        self.assertEqual(rootfs.file_mode(rootfs.DROPIN), 0o444)
        self.assertEqual(rootfs.dir_mode("etc/arxcovo"), 0o700)
        self.assertEqual(rootfs.dir_mode("usr/local/libexec/arxcovo"), 0o755)

    def test_entries_refuse_missing_or_non_elf_binaries(self):
        for bad in ({k: v for k, v in BINARIES.items() if k != rootfs.B1},
                    BINARIES | {rootfs.B1: b"#!/bin/sh\n"}, BINARIES | {"usr/bin/extra": ELF}):
            with self.assertRaises(ValueError):
                rootfs.entries(bad)

    def test_tar_contents_modes_and_split_usr_sbin(self):
        with tarfile.open(fileobj=io.BytesIO(build_tar()), mode="r:") as archive:
            members = {m.name: m for m in archive}
            for name, data in rootfs.entries(BINARIES).items():
                self.assertEqual(archive.extractfile(members[name]).read(), data)
                self.assertEqual(members[name].mode, rootfs.file_mode(name))
        self.assertTrue(members["usr/sbin"].isdir())
        self.assertEqual(members["etc/arxcovo"].mode, 0o700)
        self.assertEqual(members["etc/systemd/system/arxd.service.d"].mode, 0o755)
        self.assertTrue(all(m.uid == m.gid == 0 for m in members.values()))
        self.assertIn("etc/passwd", members)  # The frozen account overlay first.
        self.assertFalse(any(m.issym() or m.islnk() for m in members.values()))
        self.assertNotIn("var/lib/arxcovo", members)  # The driver provisions it at boot.

    def test_readback_accepts_exactly_the_expected_tree(self):
        with patch.object(pinned.base_stage, "PACKAGES", FAKE_PACKAGES):
            expected = rootfs.expected_root(rootfs.entries(BINARIES))
            read = FakeDebugfs(build_tar())
            rootfs.verify_tree(read, expected)

            extra = FakeDebugfs(build_tar())
            extra.files["etc/systemd/system/arxd.service.d/99-extra.conf"] = (stat.S_IFREG | 0o444, b"[Service]\n")
            with self.assertRaises(ValueError):
                rootfs.verify_tree(extra, expected)

            altered = FakeDebugfs(build_tar())
            mode, data = altered.files[rootfs.UNIT]
            altered.files[rootfs.UNIT] = (mode, data.replace(b"on-failure", b"always    "))
            with self.assertRaises(ValueError):
                rootfs.verify_tree(altered, expected)

            loose = FakeDebugfs(build_tar())
            loose.dirs["etc/arxcovo"] = stat.S_IFDIR | 0o755
            with self.assertRaises(ValueError):
                rootfs.verify_tree(loose, expected)

            writable = FakeDebugfs(build_tar())
            mode, data = writable.files[rootfs.ARXD]
            writable.files[rootfs.ARXD] = (stat.S_IFREG | 0o755, data)
            with self.assertRaises(ValueError):
                rootfs.verify_tree(writable, expected)


if __name__ == "__main__":
    unittest.main()
