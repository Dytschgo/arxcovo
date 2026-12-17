"""Offline packaging checks. No Cargo, ELF tools or release images run."""
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "verify_linux_release_package", Path(__file__).with_name("verify-linux-release-package.py"))
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)

WORKFLOW = (package.ROOT / ".github/workflows/linux-release-package.yml").read_text("utf-8")
IMAGES = ("arxcovo-b1", "arx-lookup", "arxd")
PIE = """ELF Header:
  Class:                             ELF64
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  LOAD           0x000000 0x0000000000000000
  0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
"""
INTERP = """  INTERP         0x000318 0x0000000000000318
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
"""
LIBC = "  0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
LOOKUP = PIE + INTERP + LIBC
TREE = "arx-lookup v0.1.0 (/checkout/crates/arx-lookup)\narxd v0.1.0 (/checkout/crates/arxd)\n"
TREE_COMMAND = ("cargo", "tree", "--locked", "--offline", "--package", "arx-lookup", "--target",
                "x86_64-unknown-linux-gnu", "--edges", "normal,build", "--no-default-features",
                "--prefix", "none", "--format", "{p}", "--color", "never")
NSS = ("getpwnam_r", "getpwuid_r", "getgrnam_r", "getgrgid_r", "getgrouplist")
SYMBOLS = "Symbol table '.dynsym' contains 6 entries:\n" + "".join(
    f"  {i}: 0000000000000000  0 FUNC GLOBAL DEFAULT UND {name}@GLIBC_2.2.5 (3)\n"
    for i, name in enumerate(NSS, 1))
VERSIONS = """Version symbols section '.gnu.version' contains 4 entries:
  000:   0 (*local*)       2 (GLIBC_2.2.5)   3 (GLIBC_2.39)   4 (GCC_3.0)
Version needs section '.gnu.version_r' contains 2 entries:
  0x0010:   Name: GLIBC_2.39  Flags: none  Version: 3
"""


def edge(key, *kinds):
    return {"pkg": key, "dep_kinds": [{"kind": kind} for kind in kinds]}


def metadata(*edges):
    return {
        "workspace_members": ["lookup", "daemon", "publisher"],
        "packages": [
            {"name": "arx-lookup", "id": "lookup", "version": "0.1.0", "features": {}, "source": None,
             "manifest_path": str(package.ROOT / "crates/arx-lookup/Cargo.toml")},
            {"name": "arxd", "id": "daemon", "version": "0.1.0"},
            {"name": "arxcovo-guest-publisher", "id": "publisher", "version": "0.1.0"},
            {"name": "rusqlite", "id": "sqlite", "version": "0.37.0"},
            {"name": "libsqlite3-sys", "id": "sys", "version": "0.35.0"},
        ],
        "resolve": {"nodes": [
            {"id": "lookup", "deps": [edge("daemon", None)]},
            {"id": "publisher", "deps": [edge("daemon", None)]},
            {"id": "daemon", "deps": list(edges)},
            {"id": "sqlite", "deps": [edge("sys", "build")]},
            {"id": "sys", "deps": []},
        ]},
    }


class WorkflowTests(unittest.TestCase):
    def test_manual_only_pinned_read_only_and_exact_upload(self):
        self.assertEqual(WORKFLOW.split("\non:\n")[1].split("\npermissions:")[0].strip(), "workflow_dispatch:")
        self.assertEqual(re.findall(r"permissions:\s+(\w+: \w+)", WORKFLOW), ["contents: read"] * 3)
        self.assertIn("runs-on: ubuntu-24.04\n    timeout-minutes: 15", WORKFLOW)
        ci = (package.ROOT / ".github/workflows/ci.yml").read_text("utf-8")
        actions = re.findall(r"uses: (.*)", WORKFLOW)
        self.assertEqual([a.split("@")[0] for a in actions],
                         ["actions/checkout", "dtolnay/rust-toolchain", "actions/upload-artifact"] * 2)
        for action in actions:
            self.assertRegex(action, r"@[a-f0-9]{40}$")
            self.assertIn(f"uses: {action}\n", ci)
        self.assertIn("ref: ${{ github.sha }}", WORKFLOW)
        self.assertIn("persist-credentials: false", WORKFLOW)
        self.assertIn("toolchain: 1.95.0", WORKFLOW)
        self.assertIn("targets: x86_64-unknown-linux-gnu, x86_64-unknown-linux-musl", WORKFLOW)
        self.assertIn("cargo fetch --locked --target x86_64-unknown-linux-musl --target x86_64-unknown-linux-gnu",
                      WORKFLOW)
        for var in ("ARXCOVO_RELEASE", "ARXCOVO_B1_SHA256", "ARXCOVO_LOOKUP_SHA256", "continue-on-error"):
            self.assertNotIn(var, WORKFLOW)
        build = WORKFLOW.index('scripts/build-linux-release.py --out-dir "$RUNNER_TEMP/arx-release"')
        verify = WORKFLOW.index('scripts/verify-linux-release-package.py "$RUNNER_TEMP/arx-release"')
        self.assertIn("--offline", WORKFLOW[build:verify])
        self.assertLess(verify, WORKFLOW.index("actions/upload-artifact"))
        self.assertIn("name: linux-release-${{ github.sha }}", WORKFLOW)
        block = WORKFLOW.split("path: |\n")[1].split("          compression-level:")[0]
        paths = textwrap.dedent(block).splitlines()
        expected = (*IMAGES, "release.sha256", "launch-closure.v3.txt", "arx-lookup-versions.txt")
        self.assertEqual(paths, ["${{ runner.temp }}/arx-release/" + name for name in expected])
        for setting in ("compression-level: 0", "if-no-files-found: error", "retention-days: 30"):
            self.assertIn(setting, WORKFLOW)

    def test_first_step_and_verifier_refuse_even_empty_loader_overrides(self):
        body = WORKFLOW.split("<<'PY'\n")[1].split("\n          PY")[0]
        code = compile(textwrap.dedent(body), "<workflow>", "exec")
        with patch.object(subprocess, "check_output", return_value=b"glibc 2.39\n") as getconf:
            for name in ("LD_PRELOAD", "LD_OTHER", "ld_AUDIT", "DyLD_LIBRARY_PATH", "GLIBC_TUNABLES"):
                with self.subTest(name=name), patch.dict(os.environ, {name: ""}, clear=True):
                    with self.assertRaises(SystemExit):
                        exec(code, {})
                    with self.assertRaises(package.Refusal):
                        package.check_environment(os.environ)
            getconf.assert_not_called()
            with patch.dict(os.environ, {"LANG": "C"}, clear=True):
                exec(code, {})
                getconf.assert_called_once_with(["getconf", "GNU_LIBC_VERSION"])
                for value in (b"glibc 2.38\n", b"glibc 2.40\n", b"glibc 2.39.1\n", b""):
                    getconf.return_value = value
                    with self.assertRaises(SystemExit):
                        exec(code, {})


class InspectionTests(unittest.TestCase):
    def test_both_static_images_require_static_x86_64_pie(self):
        for name in ("arxcovo-b1", "arxd"):
            package.check_elf(PIE, name)
            for bad in (PIE + LIBC, PIE + INTERP, PIE + "  INTERP\n", PIE + "(NEEDED)",
                        PIE.replace("ELF64", "ELF32"), PIE.replace("X86-64", "ARM"),
                        PIE.replace("DYN", "EXEC"), PIE.replace("LOAD", "NOTE"), PIE.replace("PIE", "")):
                with self.subTest(name=name, bad=bad), self.assertRaises(package.Refusal):
                    package.check_elf(bad, name)

    def test_lookup_interpreter_and_dependency_allowlist(self):
        loader = LIBC.replace("libc.so.6", "ld-linux-x86-64.so.2")
        package.check_elf(LOOKUP, "arx-lookup")
        package.check_elf(LOOKUP + loader, "arx-lookup")
        package.check_elf(LOOKUP + LIBC.replace("libc.so.6", "libgcc_s.so.1")
                          + LIBC.replace("libc.so.6", "libm.so.6"), "arx-lookup")
        for bad in (PIE + LIBC, PIE + INTERP, LOOKUP + INTERP, LOOKUP + LIBC, LOOKUP + "(NEEDED)",
                    LOOKUP.replace("/lib64/", "/lib/"), LOOKUP.replace("INTERP", "NOTE"),
                    LOOKUP.replace(".so.2]", ".so.2]extra]"), LOOKUP.replace(".so.6]", ".so.6]extra]"),
                    LOOKUP.replace("libc.so.6", "libm.so.6"), LOOKUP.replace("ELF64", "ELF32"),
                    LOOKUP + loader * 2, PIE + INTERP + loader, PIE + LIBC + loader,
                    LOOKUP + loader.replace("so.2", "so.3"),
                    LOOKUP + LIBC.replace("libc.so.6", package.LOADER),
                    LOOKUP + LIBC.replace("libc.so.6", "libsqlite3.so.0")):
            with self.subTest(bad=bad), self.assertRaises(package.Refusal):
                package.check_elf(bad, "arx-lookup")
        for tag in ("RPATH", "RUNPATH", "FILTER", "AUXILIARY", "AUDIT", "DEPAUDIT"):
            with self.subTest(tag=tag), self.assertRaises(package.Refusal):
                package.check_elf(LOOKUP + f"  0x01 ({tag}) [lib.so]\n", "arx-lookup")

    def test_only_undefined_dynamic_symbols_count_for_nss(self):
        package.check_nss(SYMBOLS)
        for symbol in NSS:
            for wrong in ("UND " + symbol + "_suffix", "12 " + symbol):
                text = SYMBOLS.replace("UND " + symbol, wrong) + SYMBOLS.replace(".dynsym", ".symtab")
                with self.subTest(wrong=wrong), self.assertRaises(package.Refusal):
                    package.check_nss(text)

    def test_every_glibc_version_is_numeric_and_at_most_2_39(self):
        package.check_versions(VERSIONS)
        package.check_versions("GLIBC_2.9 GLIBC_2.38.12 GLIBC_2.39.0")
        for text in ("", "GCC_3.0", "GLIBC_2.40", VERSIONS + "GLIBC_2.39.1", VERSIONS + "GLIBC_3.0",
                     VERSIONS + "GLIBC_", VERSIONS + "GLIBC_PRIVATE", VERSIONS + "GLIBC_2.38x",
                     VERSIONS + "GLIBC_2.39.0.0", VERSIONS.replace("(GLIBC_2.2.5)", "(GLIBC_2.40)")):
            with self.subTest(text=text), self.assertRaises(package.Refusal):
                package.check_versions(text)

    def test_sqlite_only_allowed_outside_normal_and_build_closure(self):
        package.check_lookup(metadata(), TREE)
        package.check_lookup(metadata(edge("sqlite", "dev")), TREE)
        for kinds in ((None,), ("build",), ("dev", None)):
            graph = metadata(edge("sqlite", *kinds))
            # The publisher alone can enable SQLite in the unified graph.
            package.check_lookup(graph, TREE)
            for row in ("rusqlite v0.37.0", "libsqlite3-sys v0.35.0 (/checkout/vendor/libsqlite3-sys) (*)"):
                with self.subTest(row=row, kinds=kinds), self.assertRaisesRegex(package.Refusal, "SQLite"):
                    package.check_lookup(graph, TREE + row + "\n")

    def test_lookup_requires_a_well_formed_package_scoped_tree(self):
        for tree in ("", "arx-lookup v0.1.0\n", "arxd v0.1.0\n", TREE + TREE,
                     TREE + "arxcovo-guest-publisher v0.1.0\n", TREE + "bad row\n",
                     TREE + "arxd v9.0.0\n", TREE + "rusqlite v0.37.0\n"):
            with self.subTest(tree=tree), self.assertRaises(package.Refusal):
                package.check_lookup(metadata(), tree)
        for dep in (edge("missing", None), edge("sqlite"), edge("sqlite", "unknown")):
            with self.assertRaises(package.Refusal):
                package.check_lookup(metadata(dep), TREE)

    def test_ambiguous_graph_or_wrong_lookup_package_refused(self):
        for mutate in (lambda m: m["packages"].append(m["packages"][0]),
                       lambda m: m["resolve"]["nodes"].append(m["resolve"]["nodes"][0]),
                       lambda m: m["workspace_members"].remove("lookup"),
                       lambda m: m["packages"][0].update(features={"default": ["arxd/full"]}),
                       lambda m: m["packages"][0].update(manifest_path="elsewhere")):
            graph = metadata()
            mutate(graph)
            with self.assertRaises(package.Refusal):
                package.check_lookup(graph, TREE)

    def test_rust_golden_vector(self):
        data = package.preimage(bytes(range(32)), bytes(range(32, 64)))
        self.assertEqual(len(data), 158)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5")
        with self.assertRaises(package.Refusal):
            package.preimage(b"short", bytes(32))


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.manifest = self.directory / "release.sha256"
        for name in IMAGES:
            (self.directory / name).write_bytes(name.encode())
        self.write_manifest()
        # Windows cannot represent Unix permission bits. Exercise the real
        # mode on POSIX and supply only that value on Windows.
        if os.name == "nt":
            self.enterContext(patch.object(package.stat, "S_IMODE", return_value=0o644))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.run_tool = self.enterContext(patch.object(subprocess, "run", side_effect=self.tool))
        self.reports = {
            ("/usr/bin/readelf", "-W", "-h", "-l", "-d", self.directory / name):
                LOOKUP if name == "arx-lookup" else PIE for name in IMAGES
        }
        lookup = self.directory / "arx-lookup"
        self.reports[("/usr/bin/readelf", "-W", "-s", lookup)] = SYMBOLS
        self.reports[("/usr/bin/readelf", "-W", "-V", lookup)] = VERSIONS
        self.reports[("cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                      "--filter-platform", "x86_64-unknown-linux-gnu", "--no-default-features")] = json.dumps(
                          metadata(edge("sqlite", None)))
        self.reports[TREE_COMMAND] = TREE

    def test_real_lookup_sqlite_tree_stops_before_publication(self):
        self.reports[TREE_COMMAND] += "rusqlite v0.37.0\n"
        with self.assertRaisesRegex(package.Refusal, "SQLite"):
            package.verify(self.directory)
        self.assertEqual(list(self.directory.glob("*.txt")), [])

    def write_manifest(self):
        self.digests = {name: hashlib.sha256((self.directory / name).read_bytes()).hexdigest() for name in IMAGES}
        self.manifest.write_bytes("".join(f"{value}  {name}\n" for name, value in self.digests.items()).encode())
        self.manifest.chmod(0o644)

    def tool(self, command, *, cwd, env, stdout, **kwargs):
        self.assertEqual(cwd, package.ROOT)
        self.assertEqual(env["LC_ALL"], "C")
        stdout.write(self.reports[command].encode())
        return subprocess.CompletedProcess(command, 0)

    def test_outputs_bind_only_the_two_static_images(self):
        # Independently encoded from the role offsets in the Rust golden test.
        closure = "c579df0f0fed9c0557519f779be1a5bff7e1a9d2fa8b7b5075e9ef364822931a"
        for lookup in (b"arx-lookup", b"different lookup"):
            (self.directory / "arx-lookup").write_bytes(lookup)
            self.write_manifest()
            original = self.manifest.read_bytes()
            package.verify(self.directory)
            self.assertCountEqual([call.args[0] for call in self.run_tool.call_args_list], self.reports.keys())
            self.run_tool.reset_mock()
            self.assertEqual(self.manifest.read_bytes(), original)
            for name, digest in self.digests.items():
                self.assertIn(f"{name} SHA-256 {digest}", self.output.getvalue())
            self.assertIn(closure, self.output.getvalue())
            for name, expected in (("launch-closure.v3.txt", closure + "\n"), ("arx-lookup-versions.txt", VERSIONS)):
                path = self.directory / name
                self.assertEqual(path.read_bytes(), expected.encode())
                path.unlink()

    def test_manifest_is_canonical_and_rehashed_for_each_image(self):
        original = self.manifest.read_bytes()
        a, b, c = original.splitlines(keepends=True)
        for bad in (b + a + c, a + b, original + c, original[:-1], original.replace(b"  ", b" "),
                    original.replace(b"\n", b"\r\n"), original.upper(), b"x" * 513):
            self.manifest.write_bytes(bad)
            with self.subTest(bad=bad), self.assertRaises(package.Refusal):
                package.verify(self.directory)
        self.manifest.write_bytes(original)
        for name in IMAGES:
            (self.directory / name).write_bytes(b"changed")
            with self.subTest(name=name), self.assertRaises(package.Refusal):
                package.verify(self.directory)
            (self.directory / name).write_bytes(name.encode())
        self.run_tool.assert_not_called()

    def test_manifest_mode_and_presence(self):
        for mode in (0o600, 0o664, 0o4644):
            with patch.object(package.stat, "S_IMODE", return_value=mode), self.assertRaises(package.Refusal):
                package.verify(self.directory)
        self.manifest.unlink()
        with self.assertRaises(FileNotFoundError):
            package.verify(self.directory)
        self.run_tool.assert_not_called()

    def test_empty_release_images_rejected_even_with_matching_hashes(self):
        for name in IMAGES:
            path = self.directory / name
            path.write_bytes(b"")
            self.write_manifest()
            with self.subTest(name=name), self.assertRaisesRegex(package.Refusal, "single bounded regular file"):
                package.verify(self.directory)
            path.write_bytes(name.encode())
        self.run_tool.assert_not_called()

    def test_golden_check_precedes_file_hashes(self):
        with patch.object(package, "GOLDEN", "0" * 64), patch.object(package, "verify_manifest") as verify:
            with self.assertRaisesRegex(package.Refusal, "golden"):
                package.verify(self.directory)
            verify.assert_not_called()

    def test_last_rehash_catches_changed_image_even_with_replaced_manifest(self):
        def replace(command, **kwargs):
            if "-V" in command:
                (self.directory / "arxd").write_bytes(b"changed")
                self.write_manifest()
            return self.tool(command, **kwargs)

        self.run_tool.side_effect = replace
        with self.assertRaisesRegex(package.Refusal, "changed during verification"):
            package.verify(self.directory)
        self.assertEqual(self.output.getvalue(), "")

    def test_tool_failures_or_partial_reports_stop_packaging(self):
        def fail(command, *, stderr, **kwargs):
            stderr.write(b"readelf warning")
            return self.tool(command, **kwargs)

        self.run_tool.side_effect = fail
        with self.assertRaises(package.Refusal):
            package.verify(self.directory)
        self.run_tool.side_effect = self.tool
        with patch.object(package, "MAX_REPORT", 1), self.assertRaises(package.Refusal):
            package.verify(self.directory)
        self.reports[("/usr/bin/readelf", "-W", "-V", self.directory / "arx-lookup")] += "GLIBC_2.40"
        with self.assertRaisesRegex(package.Refusal, "newer"):
            package.verify(self.directory)
        self.assertEqual(list(self.directory.glob("*.txt")), [])

    def test_reports_never_overwrite_existing_files(self):
        existing = self.directory / "arx-lookup-versions.txt"
        existing.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            package.verify(self.directory)
        self.assertEqual(existing.read_bytes(), b"existing")


if __name__ == "__main__":
    unittest.main()
