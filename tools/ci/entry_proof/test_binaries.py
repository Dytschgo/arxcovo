"""The static build and `verify_entry` gate wiring for both guest binaries."""

import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binaries  # noqa: E402
import rootfs  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("verify_entry_cli", ROOT / "tools/ci/entry_verify/verify_entry.py")
verify_entry = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = verify_entry  # dataclasses resolve their module.
_spec.loader.exec_module(verify_entry)


class Gates(unittest.TestCase):
    def parse(self, gates):
        argv = binaries.verify_command("/usr/bin/python3", Path("/job/arxd.image"), Path("/usr/bin/objdump"), gates)
        self.assertEqual(argv[:4], ["/usr/bin/python3", "-I", "-B", str(binaries.VERIFIER)])
        return verify_entry.build_parser().parse_args(argv[4:]), argv

    def test_arxd_is_audited_with_its_three_role_gates(self):
        self.assertEqual(binaries.ARXD_GATES, (
            ("arx_gated_service_run", "arx_role_gate_service_run", 1),
            ("arx_gated_stop_cleanup", "arx_role_gate_stop_cleanup", 2),
            ("arx_gated_b1_actor", "arx_role_gate_b1_actor", 4)))
        args, _ = self.parse(binaries.ARXD_GATES)
        self.assertEqual(args.allow_gate_write_symbol, "ARX_ENTRY_ROLE_GATE")
        self.assertEqual(args.gated_symbol, ["arx_gated_service_run", "arx_gated_stop_cleanup", "arx_gated_b1_actor"])
        gates = verify_entry.parse_role_gates(args.role_gate)
        self.assertEqual(sorted(gates), ["arx_gated_b1_actor", "arx_gated_service_run", "arx_gated_stop_cleanup"])
        self.assertEqual(args.role_gate, ["arx_gated_service_run=arx_role_gate_service_run:1",
                                          "arx_gated_stop_cleanup=arx_role_gate_stop_cleanup:2",
                                          "arx_gated_b1_actor=arx_role_gate_b1_actor:4"])
        self.assertEqual((args.entry_symbol, args.handoff_symbol, args.entry_section),
                         ("_arx_entry", "_start", ".text.arx_entry"))
        self.assertEqual(args.objdump, str(Path("/usr/bin/objdump")))
        self.assertIsNone(args.disassembly)

    def test_attestor_is_audited_with_role_three(self):
        args, _ = self.parse(binaries.B1_GATES)
        self.assertEqual(args.gated_symbol, ["arx_b1_role3_entry"])
        self.assertEqual(args.role_gate, ["arx_b1_role3_entry=arx_role_gate_b1_main:3"])

    def test_gate_tokens_must_be_distinct(self):
        with self.assertRaises(ValueError):
            binaries.gate_arguments((("a", "b", 1), ("c", "d", 1)))
        with self.assertRaises(ValueError):
            binaries.gate_arguments(())

    def test_ci_attestor_step_uses_the_same_gate(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
        target, caller, token = binaries.B1_GATES[0]
        self.assertIn(f"--gated-symbol {target} --role-gate {target}={caller}:{token}", ci)


class Build(unittest.TestCase):
    def test_one_locked_offline_release_musl_build_of_both_binaries(self):
        argv = binaries.build_command("cargo")
        self.assertEqual(argv, ["cargo", "build", "--locked", "--offline", "--release", "--target",
                                "x86_64-unknown-linux-musl", "--package", "arxd", "--bin", "arxd",
                                "--package", "arxcovo-b1", "--bin", "arxcovo-b1", "--message-format=json"])
        self.assertEqual(binaries.TARGET, "x86_64-unknown-linux-musl")

    def test_driver_is_std_only_static_musl(self):
        argv = binaries.driver_command("rustc", Path("/job/entry-driver"))
        self.assertEqual(argv[0], "rustc")
        self.assertEqual(argv[-1], str(binaries.DRIVER_SOURCE))
        self.assertIn("x86_64-unknown-linux-musl", argv)
        self.assertNotIn("--extern", argv)
        self.assertTrue(binaries.DRIVER_SOURCE.is_file())

    def artifacts(self, release):
        metadata = {"workspace_members": ["arxd-id", "b1-id"], "packages": [
            {"name": "arxd", "id": "arxd-id", "source": None,
             "manifest_path": str(ROOT / "crates/arxd/Cargo.toml")},
            {"name": "arxcovo-b1", "id": "b1-id", "source": None,
             "manifest_path": str(ROOT / "crates/arxcovo-b1/Cargo.toml")},
        ]}

        def artifact(package, name, test=False, opt="3"):
            exe = str(release / name)
            return {"reason": "compiler-artifact", "package_id": package, "executable": exe,
                    "filenames": [exe], "target": {"name": name, "kind": ["bin"]},
                    "profile": {"test": test, "opt_level": opt}}

        messages = [artifact("arxd-id", "arxd"), artifact("b1-id", "arxcovo-b1"),
                    {"reason": "build-finished", "success": True}]
        return metadata, messages, artifact

    def test_selects_exactly_the_two_release_executables(self):
        release = Path("/job/target/x86_64-unknown-linux-musl/release")
        metadata, messages, _ = self.artifacts(release)
        self.assertEqual(binaries.artifacts(metadata, messages, release),
                         {"arxd": release / "arxd", "arxcovo-b1": release / "arxcovo-b1"})

    def test_refuses_test_profiles_foreign_paths_and_failed_builds(self):
        release = Path("/job/target/x86_64-unknown-linux-musl/release")
        metadata, messages, artifact = self.artifacts(release)
        for bad in ([artifact("arxd-id", "arxd", test=True), messages[1], messages[2]],
                    [artifact("arxd-id", "arxd", opt="0"), messages[1], messages[2]],
                    [messages[0], messages[2]],
                    [messages[0], messages[0], messages[1], messages[2]],
                    messages[:2] + [{"reason": "build-finished", "success": False}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                binaries.artifacts(metadata, bad, release)
        with self.assertRaises(ValueError):
            binaries.artifacts(metadata, messages, Path("/elsewhere"))
        foreign = {**metadata, "packages": [{**metadata["packages"][0], "source": "registry"},
                                            metadata["packages"][1]]}
        with self.assertRaises(ValueError):
            binaries.artifacts(foreign, messages, release)

    def test_guest_paths_match_the_unit(self):
        unit = rootfs.units()[rootfs.UNIT].decode("ascii")
        self.assertIn(f"/{rootfs.ARXD} service run --unit-abi=d2-1", unit)
        self.assertEqual(rootfs.ARXD, "usr/local/libexec/arxcovo/arxd")
        self.assertEqual(rootfs.B1, "usr/local/libexec/arxcovo/arxcovo-b1")


UID = 1001
HASH = "aabbccdd11223344"  # Cargo 1.95: exactly 16 lowercase hex digits.


def info(ino=7, nlink=1, mode=stat.S_IFREG | 0o755, uid=UID, dev=3, size=4096):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=nlink, st_dev=dev, st_ino=ino, st_size=size)


DEPS = info(ino=2, mode=stat.S_IFDIR | 0o755)


class CargoLinks(unittest.TestCase):
    """Cargo 1.95 hard-links release/<bin> from release/deps/<crate>-<hash>."""

    def check(self, exe, entries, name="arxd", deps=DEPS):
        binaries.link_check(exe, deps, entries, name, UID)

    def refuse(self, exe, entries, name="arxd", deps=DEPS):
        with self.assertRaises(ValueError):
            self.check(exe, entries, name, deps)

    def test_single_link_is_accepted(self):
        self.check(info(), [])
        self.check(info(), [], deps=None)

    def test_ordinary_cargo_pair_in_deps_is_accepted(self):
        exe = info(nlink=2)
        self.check(exe, [(f"arxd-{HASH}", info(nlink=2)), (f"arxd-{HASH}.d", info(ino=9)),
                         ("libother-1.rlib", info(ino=10))])
        self.check(exe, [("arxcovo_b1-0123456789abcdef", info(nlink=2))], name="arxcovo-b1")

    def test_deps_alias_needs_the_full_cargo_basename(self):
        # The only other link must be named exactly `<crate>-<16 lowercase hex>`.
        exe = info(nlink=2)
        for name, entry in (("arxd", "arxd-"), ("arxd", "arxd-not-a-hash"), ("arxd", f"arxd-{HASH}.d"),
                            ("arxd", f"arxd-{HASH.upper()}"), ("arxd", f"arxd-{HASH[:8]}"),
                            ("arxd", f"arxd-{HASH}0"), ("arxd", f"arxd-{HASH[:15]}g"), ("arxd", f"xarxd-{HASH}"),
                            ("arxd", f"arxd-{HASH}\n"), ("arxd", f"arxd_{HASH}"), ("arxd", f"arxcovo_b1-{HASH}"),
                            ("arxcovo-b1", "arxcovo_b1-XYZ"), ("arxcovo-b1", f"arxcovo-b1-{HASH}"),
                            ("arxcovo-b1", f"arxd-{HASH}")):
            with self.subTest(entry=entry):
                self.refuse(exe, [(entry, info(nlink=2))], name=name)

    def test_external_alias_outside_deps_is_refused(self):
        # Two links, but the second is not in deps/: an alias somewhere else.
        exe = info(nlink=2)
        self.refuse(exe, [(f"arxd-{HASH}", info(ino=8, nlink=1))])
        self.refuse(exe, [])
        self.refuse(exe, [(f"arxd-{HASH}", info(nlink=2, dev=4))])
        self.refuse(exe, [(f"arxd-{HASH}", info(nlink=2))], deps=None)

    def test_unexpected_names_or_kinds_in_deps_are_refused(self):
        exe = info(nlink=2)
        for entries in ([("evil", info(nlink=2))],
                        [(f"arxcovo_b1-{HASH}", info(nlink=2))],
                        [(f"arxd-{HASH}", info(nlink=2)), ("arxd-0123456789abcdef", info(nlink=2))],
                        [(f"arxd-{HASH}", info(nlink=2, mode=stat.S_IFREG | 0o777))],
                        [(f"arxd-{HASH}", info(nlink=2, uid=0))]):
            with self.subTest(entries=entries):
                self.refuse(exe, entries)
        for deps in (info(ino=2, mode=stat.S_IFDIR | 0o777), info(ino=2, mode=stat.S_IFDIR | 0o755, uid=0),
                     info(ino=2, mode=stat.S_IFLNK | 0o777), info(ino=2, mode=stat.S_IFDIR | 0o755, dev=9)):
            with self.subTest(deps=deps):
                self.refuse(exe, [(f"arxd-{HASH}", info(nlink=2))], deps=deps)

    def test_three_links_are_refused(self):
        self.refuse(info(nlink=3), [(f"arxd-{HASH}", info(nlink=3))])
        self.refuse(info(nlink=0), [])

    def test_symlinks_writable_and_foreign_files_are_refused(self):
        for exe in (info(mode=stat.S_IFLNK | 0o777), info(mode=stat.S_IFREG | 0o775),
                    info(mode=stat.S_IFREG | 0o757), info(mode=stat.S_IFREG | 0o4755),
                    info(mode=stat.S_IFREG | 0o644), info(uid=0)):
            with self.subTest(exe=exe):
                self.refuse(exe, [])


ELF = b"\x7fELF\x02\x01" + b"\0" * 58


class ReadRaces(unittest.TestCase):
    """`read_release` re-admits the path, its links and the open file after the read."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.release = Path(self.directory.name) / "release"
        self.release.mkdir()
        self.exe = self.release / "arxd"
        self.exe.write_bytes(ELF)
        self.pair = [(f"arxd-{HASH}", info(nlink=2, size=len(ELF)))]

    def tearDown(self):
        self.directory.cleanup()

    def read(self, links, fstats):
        """Run `read_release` with each `lstat` view and each `fstat` in turn."""
        links, fstats = iter(links), iter(fstats)
        with mock.patch.object(binaries, "_links", lambda path: next(links)), \
                mock.patch.object(binaries.os, "fstat", lambda fd: next(fstats)):
            return binaries.read_release(self.exe, 1024, uid=UID)

    def refuse(self, links, fstats):
        result = None
        with self.assertRaises(ValueError):
            result = self.read(links, fstats)
        self.assertIsNone(result)

    def view(self, nlink, entries=None):
        return info(nlink=nlink, size=len(ELF)), (DEPS if nlink == 2 else None), (
            (self.pair if entries is None else entries) if nlink == 2 else ())

    def test_unchanged_single_and_cargo_pair_read(self):
        for nlink in (1, 2):
            with self.subTest(nlink=nlink):
                view = self.view(nlink)
                self.assertEqual(self.read([view, view], [view[0], view[0]]), ELF)

    def test_link_added_during_read_refuses(self):
        # 1 -> 2: the post-read path is even a valid Cargo pair, but the link
        # count moved while the bytes were read.
        one, two = self.view(1), self.view(2)
        self.refuse([one, two], [one[0], two[0]])
        self.refuse([one, two], [one[0], one[0]])  # Only the path view changed.
        self.refuse([one, one], [one[0], two[0]])  # Only the open file changed.
        # 2 -> 3: a third link appeared beside the Cargo pair.
        three = info(nlink=3, size=len(ELF)), DEPS, [(f"arxd-{HASH}", info(nlink=3, size=len(ELF)))]
        self.refuse([two, three], [two[0], three[0]])
        self.refuse([two, two], [two[0], three[0]])
        self.refuse([two, three], [two[0], two[0]])

    def test_link_removed_or_file_replaced_during_read_refuses(self):
        one, two = self.view(1), self.view(2)
        self.refuse([two, one], [two[0], one[0]])
        replaced = info(ino=99, size=len(ELF)), None, ()
        self.refuse([one, replaced], [one[0], one[0]])
        grown = info(size=len(ELF) + 1), None, ()
        self.refuse([one, grown], [one[0], grown[0]])
        # The open file is already not the admitted one.
        self.refuse([one, one], [info(ino=99, size=len(ELF)), one[0]])

    def test_post_read_sibling_must_still_be_the_cargo_pair(self):
        two = self.view(2)
        renamed = self.view(2, [(f"arxd-{HASH}.d", info(nlink=2, size=len(ELF)))])
        self.refuse([two, renamed], [two[0], two[0]])

    def test_short_read_refuses(self):
        one = self.view(1)
        with mock.patch.object(binaries, "_read_bytes", lambda stream, size: ELF[:-1]):
            self.refuse([one, one], [one[0], one[0]])


@unittest.skipUnless(os.name == "posix" and hasattr(os, "getuid"), "POSIX links and modes")
class CargoLinksOnDisk(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.release = Path(self.directory.name) / "release"
        (self.release / "deps").mkdir(parents=True, mode=0o755)
        os.chmod(self.release / "deps", 0o755)
        self.deps = self.release / "deps" / f"arxd-{HASH}"
        self.deps.write_bytes(b"\x7fELF\x02\x01" + b"\0" * 58)
        os.chmod(self.deps, 0o755)
        self.exe = self.release / "arxd"

    def tearDown(self):
        self.directory.cleanup()

    def test_single_and_cargo_linked_executables_read(self):
        os.link(self.deps, self.exe)
        self.assertEqual(binaries.read_release(self.exe, 1024), self.deps.read_bytes())
        self.exe.unlink()
        self.exe.write_bytes(self.deps.read_bytes())
        os.chmod(self.exe, 0o755)
        self.assertEqual(binaries.read_release(self.exe, 1024), self.deps.read_bytes())

    def test_external_alias_and_third_link_refuse(self):
        outside = Path(self.directory.name) / "alias"
        os.link(self.deps, outside)
        self.deps.unlink()
        os.link(outside, self.exe)
        self.assertEqual(self.exe.lstat().st_nlink, 2)
        with self.assertRaises(ValueError):
            binaries.read_release(self.exe, 1024)  # Two links, the other outside deps/.
        os.link(outside, self.deps)
        self.assertEqual(self.exe.lstat().st_nlink, 3)
        with self.assertRaises(ValueError):
            binaries.read_release(self.exe, 1024)  # The Cargo pair plus an alias.

    def test_symlink_refuses(self):
        os.symlink(self.deps, self.exe)
        with self.assertRaises(ValueError):
            binaries.read_release(self.exe, 1024)

    def race(self, link):
        real = binaries._read_bytes

        def read(stream, size):
            data = real(stream, size)
            os.link(self.deps, link)  # A new link appears while the bytes are read.
            return data
        result = None
        with mock.patch.object(binaries, "_read_bytes", read), self.assertRaises(ValueError):
            result = binaries.read_release(self.exe, 1024)
        self.assertIsNone(result)

    def test_link_added_during_read_refuses_on_disk(self):
        self.exe.write_bytes(self.deps.read_bytes())
        os.chmod(self.exe, 0o755)
        self.deps.unlink()
        self.deps = self.exe
        self.race(self.release / "deps" / f"arxd-{HASH}")  # 1 -> 2, a valid Cargo pair afterwards.

    def test_third_link_added_during_read_refuses_on_disk(self):
        os.link(self.deps, self.exe)
        self.race(Path(self.directory.name) / "alias")  # 2 -> 3.


if __name__ == "__main__":
    unittest.main()
