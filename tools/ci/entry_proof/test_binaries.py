"""The static build and `verify_entry` gate wiring for both guest binaries."""

import importlib.util
import json
import hashlib
from contextlib import ExitStack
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
    TREE = "arx-lookup v0.1.0 (/repo/crates/arx-lookup)\narxd v0.1.0 (/repo/crates/arxd)\n"

    def lookup_metadata(self):
        members = [*binaries.ORDER, "arxcovo-guest-publisher"]
        return dict(workspace_members=members, packages=[
            dict(name=n, id=n, version="0.1.0", source=None, features={}, manifest_path=str(ROOT/"crates"/n/"Cargo.toml"))
            for n in members
        ] + [dict(name=n, id=n, version="0.1.0") for n in ("rusqlite", "libsqlite3-sys", "extra")], resolve=dict(nodes=[
            dict(id="arx-lookup", deps=[dict(pkg="arxd", dep_kinds=[dict(kind=None)])]),
            # The publisher's full feature adds both SQLite and an ordinary
            # unrelated package to arxd's workspace-wide resolution.
            dict(id="arxd", deps=[dict(pkg=n, dep_kinds=[dict(kind=None)]) for n in ("rusqlite", "extra")]),
            dict(id="arxcovo-guest-publisher", deps=[dict(pkg="arxd", dep_kinds=[dict(kind=None)])]),
            dict(id="extra", deps=[]),
            dict(id="rusqlite", deps=[dict(pkg="libsqlite3-sys", dep_kinds=[dict(kind="build")])]),
            dict(id="libsqlite3-sys", deps=[]),
        ]))

    def test_lookup_excludes_sqlite_in_both_graph_and_stream(self):
        metadata = self.lookup_metadata()
        rows = [dict(reason="compiler-artifact", package_id=n) for n in ("arxd", "arx-lookup")]
        rows.append(dict(reason="build-finished", success=True))
        binaries.lookup_provenance(metadata, rows, self.TREE)
        for package in ("libsqlite3-sys", "rusqlite", "unresolved", "extra", "arxcovo-guest-publisher"):
            for reason in ("compiler-artifact", "build-script-executed", "compiler-message"):
                with self.subTest(package=package, reason=reason), self.assertRaises(ValueError):
                    binaries.lookup_provenance(metadata, [dict(reason=reason, package_id=package), *rows], self.TREE)
        for tree in ("", "arxd v0.1.0\n", self.TREE + self.TREE, self.TREE + "invalid",
                     self.TREE + "rusqlite v0.1.0 (*)", self.TREE + "libsqlite3-sys v0.1.0 (/vendor)",
                     self.TREE + "arxcovo-guest-publisher v0.1.0", self.TREE + "extra v0.2.0"):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                binaries.lookup_provenance(metadata, rows, tree)
        extra = dict(reason="compiler-artifact", package_id="extra")
        binaries.lookup_provenance(metadata, [extra, *rows], self.TREE + "extra v0.1.0 (proc-macro)\n")
        with self.assertRaises(ValueError):
            binaries.lookup_provenance(metadata, rows[1:], self.TREE)
        metadata["packages"][1]["features"] = {"default": ["arxd/full"]}
        with self.assertRaises(ValueError):
            binaries.lookup_provenance(metadata, rows, self.TREE)

    def test_lookup_tree_cannot_admit_missing_or_ambiguous_metadata(self):
        rows = [dict(reason="compiler-artifact", package_id=n) for n in ("arxd", "arx-lookup")]
        rows.append(dict(reason="build-finished", success=True))
        for kind in ("dev", "unknown", None, "build"):
            graph = self.lookup_metadata()
            graph["resolve"]["nodes"][1]["deps"].append(dict(pkg="other", dep_kinds=[dict(kind=kind)]))
            if kind != "build":
                graph["packages"].append(dict(name="extra" if kind is None else "other", id="other", version="0.1.0"))
                graph["resolve"]["nodes"].append(dict(id="other", deps=[]))
            row = {"dev": "other v0.1.0\n", None: "extra v0.1.0\n"}.get(kind, "")
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                binaries.lookup_provenance(graph, rows, self.TREE + row)

    def test_locked_both_targets_then_three_offline_builds(self):
        self.assertEqual(binaries.fetch_command("cargo"), ["cargo", "fetch", "--locked", "--target",
                         binaries.MUSL, "--target", binaries.GNU])
        for spec in (*binaries.release.STAGE1, binaries.release.STAGE2):
            self.assertEqual(binaries.build_command("cargo", *spec),
                             [*binaries.release.cargo_build(*spec, True), "--message-format=json"])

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

    def test_exact_artifact_for_each_target(self):
        for name, triple in zip(binaries.ORDER, (binaries.MUSL, binaries.GNU, binaries.MUSL)):
            release = Path("/job/target") / triple / "release"
            metadata, messages, make = self.artifacts(release)
            identifier = f"{name}-own"
            metadata = {"workspace_members": [identifier], "packages": [
                dict(name=name, id=identifier, source=None, manifest_path=str(ROOT/"crates"/name/"Cargo.toml"))]}
            event = make(identifier, name)
            good = [event, messages[-1]]
            def select(rows, path=release):
                return binaries.artifact(metadata, rows, path, name, name)
            self.assertEqual(select(good), release/name)
            for bad in ([make(identifier, name, test=True), messages[-1]],
                        [make(identifier, name, opt="0"), messages[-1]],
                        [event, *good], [event], [messages[-1]], [event, dict(reason="build-finished", success=False)]):
                with self.assertRaises(ValueError):
                    select(bad)
            with self.assertRaises(ValueError):
                select(good, Path("/elsewhere"))
            metadata["packages"][0]["source"] = "registry"
            with self.assertRaises(ValueError):
                select(good)

    def test_launch_closure_golden(self):
        a, b = bytes(range(32)), bytes(range(32, 64))
        self.assertEqual(binaries.launch_closure(a, b),
                         "5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5")
        self.assertNotEqual(binaries.launch_closure(a, b), binaries.launch_closure(b, a))
        with self.assertRaises(ValueError):
            binaries.launch_closure(a[:-1], b)

    def test_build_orchestration_and_post_audit_rehash(self):
        role, stock = binaries.pinned.role_build, binaries.pinned.role_build.stock
        with ExitStack() as stack:
            job = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
            def patch(obj, key, **kw):
                return stack.enter_context(mock.patch.object(obj, key, **kw))
            for key in ("_host", "_private"):
                patch(binaries.pinned.qemu_runtime, key)
            for key in ("remaining", "gcc_include", "stage_headers"):
                patch(stock, key)
            patch(role, "_source")
            patch(role, "_rust", return_value=job/"cargo")
            patch(role, "_read", side_effect=lambda path, limit: ELF + path.name.encode())
            patch(binaries, "read_release", side_effect=lambda path, limit: ELF + path.name.encode())
            patch(binaries.pinned.stage, "_stock", return_value="objdump")
            stack.enter_context(mock.patch.dict(os.environ, ARX_HOSTED_START_NS="1"))
            original = stock.clean_environment
            def env(work):
                return original(work) | dict.fromkeys((*binaries.release.RELEASE_VARS, binaries.release.MUSL_CC), "stale")
            patch(stock, "clean_environment", side_effect=env)
            pre = patch(role, "_preflight")
            builds, checks, gates = [], [], []
            def cargo(argv, output, env, deadline):
                target = Path(env["CARGO_TARGET_DIR"])
                if argv[1] == "metadata":
                    self.assertNotIn(binaries.release.MUSL_CC, env)
                    triple = argv[argv.index("--filter-platform")+1]
                    self.assertEqual("--no-default-features" in argv, triple == binaries.GNU)
                    return json.dumps(self.lookup_metadata())
                if argv[1] == "tree":
                    self.assertNotIn(binaries.release.MUSL_CC, env)
                    self.assertEqual(argv, [job/"cargo", "tree", "--locked", "--offline", "--package",
                                            "arx-lookup", "--target", binaries.GNU, "--edges", "normal,build",
                                            "--no-default-features", "--prefix", "none", "--format", "{p}",
                                            "--color", "never"])
                    return self.TREE.encode()
                triple, name = argv[argv.index("--target")+1], argv[argv.index("--bin")+1]
                builds.append((name, triple, env))
                exe = target/triple/"release"/name
                event = dict(reason="compiler-artifact", package_id=name, executable=str(exe),
                             filenames=[str(exe)], target=dict(name=name, kind=["bin"]),
                             profile=dict(test=False, opt_level="3"))
                rows = [event]
                if name == "arx-lookup":
                    rows.append(dict(reason="compiler-artifact", package_id="arxd", target=dict(kind=["lib"])))
                if name == "arxcovo-b1":
                    library = exe.parent/"deps"/("libarxcovo_b1-" + "a"*16 + ".rlib")
                    library.parent.mkdir(parents=True)
                    library.touch()
                    rows.append(dict(event, executable=None, filenames=[str(library)],
                                     target=dict(name="arxcovo_b1", kind=["lib"])))
                return "\n".join(map(json.dumps, [*rows, dict(reason="build-finished", success=True)]))
            patch(role, "_cargo_json", side_effect=cargo)
            def run(argv, env, cwd, deadline, **opts):
                self.assertNotIn(binaries.release.MUSL_CC, env)
                if "--exact" in argv:
                    self.assertEqual(argv[-1], "filter_test::unprivileged_reader_cannot_claim_a_dump")
                    self.assertIn("sys::tests::partial_attach_drains_stops_before_retry", argv)
                    self.assertIn("witness::tests::bus_frames_cannot_claim_the_exchange", argv)
                    self.assertIn("witness::tests::teardown_requires_terminal_confirmation", argv)
                    self.assertIn("witness::teardown::unexpected_or_missing_terminal_status_fails", argv)
                    return "test result: ok. 11 passed; 0 failed; 0 ignored;"
                if "--metadata" in argv:
                    checks.append((argv[-3].name, argv[-1].name))
                if "--role-gate" in argv:
                    gates.append((Path(argv[4]).name, argv.count("--role-gate")))
                    if corrupt:
                        Path(argv[4]).write_bytes(b"modified")
            patch(stock, "run", side_effect=run)
            elf = patch(role, "_elf")
            corrupt = False
            result = binaries.build(job, 11, sizing=True)
            self.assertEqual([(n, t) for n, t, _ in builds],
                             list(zip(binaries.ORDER, (binaries.MUSL, binaries.GNU, binaries.MUSL))))
            self.assertEqual(len({env["CARGO_TARGET_DIR"] for _, _, env in builds}), 1)
            self.assertEqual(pre.call_count, 4)
            for call in pre.call_args_list:
                self.assertNotIn(binaries.release.MUSL_CC, call.args[0])
            for _, _, env in builds:
                self.assertEqual(env[binaries.release.MUSL_CC], str(job/"entry-build/bin/musl-gcc"))
            for _, _, env in builds[:2]:
                self.assertFalse(set(binaries.release.RELEASE_VARS) & env.keys())
            self.assertEqual([builds[2][2][k] for k in binaries.release.RELEASE_VARS],
                             ["1", result.digests["arxcovo-b1"], result.digests["arx-lookup"]])
            self.assertEqual(checks, [(f"metadata-{binaries.MUSL}.json", "stage2-arxd.jsonl")])
            self.assertEqual(gates, [("arxd.image", 3), ("arxcovo-b1.image", 1)])
            self.assertEqual([call.args[1] for call in elf.call_args_list].count(binaries.GNU), 2)
            self.assertEqual(list(result.files)[-1], rootfs.MANIFEST)
            self.assertEqual(result.files[rootfs.MANIFEST], "".join(
                f"{hashlib.sha256(ELF+n.encode()).hexdigest()}  {n}\n" for n in binaries.ORDER).encode())
            corrupt = True
            other = job/"other"
            other.mkdir()
            with self.assertRaisesRegex(ValueError, "phase=audit"):
                binaries.build(other, 11)

    def test_guest_paths_match_the_unit(self):
        unit = rootfs.units()[rootfs.UNIT].decode("ascii")
        self.assertIn(f"/{rootfs.ARXD} service run --unit-abi=d2-2", unit)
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
