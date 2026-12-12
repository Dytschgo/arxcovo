"""Unit tests for the static SQLite developer command. No Cargo or native probes."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "static_sqlite", Path(__file__).with_name("run-static-sqlite.py"))
static = importlib.util.module_from_spec(spec)
spec.loader.exec_module(static)

ELF = """ELF Header:
  Class:                             ELF64
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
Program Headers:
  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x000004 0x000004 R   0x1000
  DYNAMIC        0x000004 0x0000000000000004 0x0000000000000004 0x000004 0x000004 RW  0x8
Dynamic section at offset 0x4 contains 1 entry:
 0x000000006ffffffb (FLAGS_1)            Flags: PIE
"""


def libtest_output(rows):
    passed = sum(status == "ok" for _, status in rows)
    return (
        f"running {len(rows)} tests\n"
        + "".join(f"test {name} ... {status}\n" for name, status in rows)
        + f"test result: ok. {passed} passed; 0 failed; {len(rows) - passed} ignored; "
        "0 measured; 100 filtered out; finished in 0.03s\n"
    )


class RunStaticSqlite(unittest.TestCase):
    def test_elf_requires_pie_and_refuses_loader_and_dependencies(self):
        static.check_elf(ELF)
        for report in (
            ELF.replace("DYN", "EXEC"), ELF.replace("PIE", "NOW"),
            ELF.replace("ELF64", "ELF32"), ELF.replace("X86-64", "AArch64"),
            ELF.replace("  LOAD", "  NOTE"),
            ELF + "  INTERP         0x000004\n",
            ELF + " 0x0000000000000001 (NEEDED)             Shared library: [libc.so]\n",
        ):
            with self.subTest(report=report), self.assertRaises(static.RunError):
                static.check_elf(report)

    def test_cargo_always_preflights_before_starting(self):
        with patch.object(static, "run", side_effect=[b"", b"cargo output"]) as invoke:
            self.assertEqual(static.cargo("build", ["build"], {"VAR": "inherited"}, "musl-gcc"),
                             b"cargo output")
        preflight, cargo = (call.args for call in invoke.call_args_list)
        self.assertEqual(preflight[1][-2:], ["--check-loader-env", "--static-run"])
        self.assertEqual(preflight[3], {"VAR": "inherited"})
        self.assertEqual(cargo[1], ["cargo", "build"])
        self.assertEqual(cargo[3], {"VAR": "inherited", "CC_x86_64_unknown_linux_musl": "musl-gcc"})
        with patch.object(static, "run", side_effect=static.RunError("preflight")) as invoke:
            with self.assertRaisesRegex(static.RunError, "^preflight$"):
                static.cargo("build", ["build"], {}, "musl-gcc")
            invoke.assert_called_once()

    def test_process_failure_drops_raw_output(self):
        result = subprocess.CompletedProcess(["private command"], 42,
                                             stdout=b"private stdout", stderr=b"private stderr")
        with patch.object(static.subprocess, "run", return_value=result) as invoke,                 contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(static.RunError, "^build exited with status 42$"):
                static.run("build", ["private command"], "private path", {})
        self.assertEqual(output.getvalue(), "Running build\n")
        self.assertEqual(invoke.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_artifact_identity_comes_from_cargo_messages(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as temporary:
            root = Path(temporary).resolve()
            release = root / static.TARGET / "release"
            release.mkdir(parents=True)
            daemon, harness, library = (release / name for name in ("daemon", "test-hash", "libsqlite3.a"))
            for path in (daemon, harness, library):
                path.touch(mode=0o700)
            metadata = {"packages": [{"name": "arxd", "id": "app"},
                                     {"name": "libsqlite3-sys", "id": "sqlite"}],
                        "resolve": {"nodes": [{"id": "sqlite", "features": ["bundled"]}]}}

            def artifact(package, kind, *, test=False, executable=None, features=()):
                return {"reason": "compiler-artifact", "package_id": package,
                        "target": {"name": "arxd", "kind": [kind]}, "profile": {"test": test},
                        "executable": str(executable) if executable is not None else None,
                        "features": list(features)}

            daemon_art = artifact("app", "bin", executable=daemon)
            test_art = artifact("app", "lib", test=True, executable=harness)
            sqlite_art = artifact("sqlite", "lib", features=["bundled"])
            build = {"reason": "build-script-executed", "package_id": "sqlite", "out_dir": str(release)}
            baseline = [daemon_art, test_art, sqlite_art, build,
                        artifact("wrong", "lib", test=True, executable=daemon),
                        artifact("app", "lib")]
            for test, expected in ((False, daemon), (True, harness)):
                self.assertEqual(static.artifacts(metadata, baseline, release, test=test),
                                 (expected, library, ["bundled"]))

            outside = root / "outside"
            outside.touch()
            variants = (
                [m for m in baseline if m is not test_art],
                [*baseline, test_art],
                [{**m, "executable": str(outside)} if m is test_art else m for m in baseline],
                [{**m, "features": []} if m is sqlite_art else m for m in baseline],
                [{**m, "out_dir": str(root)} if m is build else m for m in baseline],
            )
            for messages in variants:
                with self.subTest(messages=messages), self.assertRaises((static.RunError, OSError)):
                    static.artifacts(metadata, messages, release, test=True)

            metadata_path = root / "metadata.json"
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
            raw_messages = [*baseline, {"reason": "compiler-message", "message": "private diagnostic"}]
            data = "\n".join(map(json.dumps, raw_messages)).encode()
            symbols = "\n".join(f"{name} T 0 1" for name in static.SYMBOLS).encode()
            for test, expected in ((False, daemon), (True, harness)):
                with patch.object(static, "cargo", return_value=data), \
                        patch.object(static, "run", side_effect=[b"", ELF.encode(), symbols]) as invoke, \
                        contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(static.build_candidate("build", [], metadata_path, root,
                                                           {"CARGO_TARGET_DIR": str(root)}, "musl-gcc",
                                                           test=test), expected)
                checker, elf, nm = (call.args[1] for call in invoke.call_args_list)
                self.assertEqual(checker[-1], "--self-test")
                self.assertNotIn("private diagnostic", checker[-2].read_text(encoding="utf-8"))
                self.assertEqual((elf[0], elf[-1], nm[0], nm[-1]), ("readelf", expected, "nm", expected))
                self.assertIn("static=sqlite3 libsqlite3.a SHA-256", output.getvalue())
                self.assertNotIn(str(root), output.getvalue())
            with patch.object(static, "cargo", return_value=data), \
                    patch.object(static, "run", side_effect=[b"", ELF.encode(), b"unrelated T 0 1"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(static.RunError, "missing linked bound SQLite"):
                    static.build_candidate("build", [], metadata_path, root,
                                           {"CARGO_TARGET_DIR": str(root)}, "musl-gcc", test=True)

    def test_requires_real_counts_exact_ignores_and_crash_parents(self):
        selector = "cluster::log_store::"
        parent, child = "tests::four_process_kills_recover_exact_pre_post_and_replay", "tests::crash_child"
        rows = [(selector + parent, "ok"), (selector + child, "ignored, fixture")]
        args = (selector, 2, {child}, {parent})
        self.assertEqual(static.test_counts(libtest_output(rows), *args), (1, 1))
        for data in (
            libtest_output(rows[:1]),
            libtest_output([rows[0], rows[0]]),
            libtest_output([rows[0], (selector + "tests::other", "ignored")]),
            libtest_output([(selector + "tests::other", "ok"), rows[1]]),
            libtest_output(rows).replace("1 passed", "2 passed"),
            libtest_output(rows).replace("0 failed", "1 failed"),
            libtest_output(rows).replace(" ... ok", " ... FAILED"),
            libtest_output(rows).replace("test result:", "other result:"),
        ):
            with self.subTest(data=data), self.assertRaises(static.RunError):
                static.test_counts(data, *args)

    def test_migration_runs_exactly_once_on_same_test_executable(self):
        def fake_run(stage, command, cwd, env):
            self.assertEqual((command[0], command[1]), ("test-harness", stage))
            if stage == static.MIGRATION:
                self.assertIn("--exact", command)
                return libtest_output([(stage, "ok")]).encode()
            self.assertNotIn("--exact", command)
            _, count, ignored, required = next(suite for suite in static.SUITES if suite[0] == stage)
            rows = [(stage + name, "ignored") for name in ignored]
            rows += [(stage + name, "ok") for name in required]
            rows += [(stage + f"case_{i}", "ok") for i in range(count - len(rows))]
            return libtest_output(rows).encode()

        with patch.object(static, "run", side_effect=fake_run) as invoke,                 contextlib.redirect_stdout(io.StringIO()) as output:
            static.run_tests("test-harness", ".", {})
        self.assertEqual([call.args[0] for call in invoke.call_args_list],
                         [*(suite[0] for suite in static.SUITES), static.MIGRATION])
        self.assertIn("PASS cluster SQLite suites 63 passed, 2 ignored", output.getvalue())
        with self.assertRaises(static.RunError):
            static.test_counts(libtest_output([(static.MIGRATION + "_other", "ok")]),
                               static.MIGRATION, 1, set(), {""}, exact=True)
