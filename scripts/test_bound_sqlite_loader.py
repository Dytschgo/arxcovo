"""Loader and static SQLite command tests. No Cargo, compiler or native loading."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('bound_sqlite', Path(__file__).with_name('check-bound-sqlite.py'))
bound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bound)

class LoaderBoundary(unittest.TestCase):
    def test_clean_parent_and_benign_names(self):
        bound.loader_environment({'PATH': 'ordinary', 'CARGO_HOME': 'ordinary'})
        self.assertFalse(bound.loader_key('MY_DYLD_PATH'))

    def test_parent_loader_keys_refuse_regardless_of_value(self):
        for key in ['DYLD_FALLBACK_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES',
                    'DYLD_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH',
                    'DYLD_FALLBACK_FRAMEWORK_PATH', 'DYLD_UNKNOWN',
                    'dyld_fallback_library_path', 'LD_PRELOAD', 'ld_preload']:
            for value in ['', '0', 'synthetic-path']:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    bound.loader_environment({key: value})

    def setUp(self):
        # Explicit scratch, including hosted runner tests; never default owner Temp.
        self.folder = tempfile.TemporaryDirectory(dir=os.environ['TMP'])
        self.base = Path(self.folder.name).resolve(strict=True)
        self.root = self.base / 'workspace'
        self.home = self.base / 'cargo-home'
        self.root.mkdir(); self.home.mkdir()

    def tearDown(self):
        self.folder.cleanup()

    def check_config(self, location, text, *, static_run=False):
        folder = {'workspace': self.root / '.cargo',
                  'ancestor': self.base / '.cargo', 'home': self.home}[location]
        folder.mkdir(exist_ok=True)
        path = folder / 'config.toml'
        path.write_text(text, encoding='utf-8')
        try:
            with patch.dict(os.environ, {'CARGO_HOME': str(self.home)}, clear=True):
                bound.configs(self.root, loader=True, static_run=static_run)
        finally:
            path.unlink()

    def test_config_string_force_and_relative_refuse_at_every_location(self):
        for location in ['workspace', 'ancestor', 'home']:
            for value in ['""', '"0"', '{ value="synthetic", force=true }',
                          '{ value="synthetic", relative=true }']:
                with self.subTest(location=location, value=value), self.assertRaises(ValueError):
                    self.check_config(location, '[env]\nDYLD_FALLBACK_LIBRARY_PATH = '+value+'\n')

    def test_config_other_loader_and_include_refuse(self):
        for text in ['[env]\nLD_PRELOAD=""\n', '[env]\ndyld_unknown="0"\n',
                     'include=[]\n', 'include="unread.toml"\n']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.check_config('home', text)

    def test_benign_config_passes(self):
        for location in ['workspace', 'ancestor', 'home']:
            self.check_config(location, '[env]\nBENIGN={ value="ordinary", force=true }\n')
            self.check_config(location, '[target.x86_64-pc-windows-msvc]\nlinker="ordinary"\n')

    def test_static_build_overrides_refuse_even_with_empty_values(self):
        bound.static_environment({'PATH': '', 'CARGO_TARGET_DIR': '', 'CARGO_BUILD_JOBS': '2'})
        for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WORKSPACE_WRAPPER',
                    'CARGO_BUILD_RUSTC', 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER',
                    'CARGO_PROFILE_RELEASE_STRIP', 'LIBSQLITE3_FLAGS', 'CC_x86_64_unknown_linux_musl',
                    'TARGET_AR', 'HOST_CPPFLAGS', 'LD_LIBRARY_PATH'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                bound.static_environment({key: ''})

    def test_static_build_checks_config_at_each_location(self):
        for location in ['workspace', 'ancestor', 'home']:
            self.check_config(location, '[build]\njobs=2\n', static_run=True)
            for text in ('[build]\nrustflags=[]\n', '[env]\nCC="custom"\n',
                         '[target.x86_64-unknown-linux-musl]\nlinker="custom"\n',
                         '[profile.release]\nstrip="symbols"\n', 'include=[]\n'):
                with self.subTest(location=location, text=text), self.assertRaises(ValueError):
                    self.check_config(location, text, static_run=True)

    def test_empty_cargo_home_cannot_redirect_preflight_to_checkout(self):
        # Cargo falls back to HOME/.cargo for an empty CARGO_HOME.
        config = self.home / '.cargo'
        config.mkdir()
        (config / 'config.toml').write_text('[build]\nrustflags=["-Cdebuginfo=2"]\n')
        with patch.dict(os.environ, {'HOME': str(self.home), 'CARGO_HOME': ''}, clear=True):
            with self.assertRaisesRegex(ValueError, 'CARGO_HOME'):
                bound.configs(self.root, loader=True, static_run=True)

    def test_static_build_refuses_cargo_path_overrides(self):
        for location in ('home', 'workspace', 'ancestor'):
            for text in ('paths=["../local"]\n', 'paths=[]\n'):
                with self.subTest(location=location, text=text), self.assertRaises(ValueError):
                    self.check_config(location, text, static_run=True)

    def test_config_must_be_regular_before_open(self):
        (self.home / 'config').mkdir()
        with patch.dict(os.environ, {'CARGO_HOME': str(self.home)}, clear=True):
            with self.assertRaisesRegex(ValueError, 'regular file'):
                bound.configs(self.root, loader=True, static_run=True)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFO required')
    def test_static_preflight_refuses_fifo_without_waiting_for_writer(self):
        script = Path(__file__).with_name('check-bound-sqlite.py')
        env = {'CARGO_HOME': str(self.home)}
        command = [sys.executable, '-I', '-B', str(script), '--check-loader-env', '--static-run']
        subprocess.run(command, env=env, capture_output=True, timeout=10, check=True)
        os.mkfifo(self.home / 'config.toml')
        result = subprocess.run(command, env=env, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr.strip(), b'Static build preflight refused inherited or configured overrides')

    @contextlib.contextmanager
    def open_probe(self, target, *, before_open=None, fstat_mode=None, nonblock=None):
        """Record lstat, open and fstat of target; optionally act just before the real open.

        The hook never delegates an open without O_NONBLOCK, so a regression
        fails the test instead of blocking on a writerless FIFO.
        """
        events = []
        real_lstat, real_open, real_fstat = Path.lstat, os.open, os.fstat
        # On a platform without O_NONBLOCK the caller supplies a synthetic bit.
        flag = nonblock if nonblock is not None else os.O_NONBLOCK

        def lstat(path):
            result = real_lstat(path)
            if path == target:
                events.append(('lstat', stat.S_IFMT(result.st_mode)))
            return result

        def opener(name, flags, *rest):
            if os.fspath(name) != os.fspath(target):
                return real_open(name, flags, *rest)
            events.append(('open', bool(flags & flag)))
            if not flags & flag:
                raise AssertionError('input open without O_NONBLOCK')
            if before_open is not None:
                before_open()
                events.append(('swap',))
            return real_open(name, flags & ~flag if nonblock is not None else flags, *rest)

        def fstat(fd):
            result = real_fstat(fd)
            if fstat_mode is not None:
                fields = list(result[:10])
                fields[0] = fstat_mode | stat.S_IMODE(result.st_mode)
                result = os.stat_result(fields)
            events.append(('fstat', stat.S_IFMT(result.st_mode)))
            return result

        with patch.object(Path, 'lstat', lstat), patch.object(bound.os, 'open', opener), \
                patch.object(bound.os, 'fstat', fstat):
            yield events

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFO required')
    def test_fifo_substituted_after_lstat_refuses_without_waiting_for_writer(self):
        # The regular file passes every pre-open lstat. The writerless FIFO
        # replaces it after them and before the real open.
        target = self.home / 'config.toml'
        target.write_text('[build]\njobs=2\n', encoding='utf-8')

        def substitute():
            target.unlink()
            os.mkfifo(target)

        with patch.dict(os.environ, {'CARGO_HOME': str(self.home)}, clear=True), \
                self.open_probe(target, before_open=substitute) as events, \
                self.assertRaisesRegex(ValueError, 'regular file'):
            bound.configs(self.root, loader=True, static_run=True)
        self.assertTrue(stat.S_ISFIFO(os.lstat(target).st_mode))
        *checks, opened, swapped, after = events
        self.assertTrue(checks)
        self.assertEqual(checks, [('lstat', stat.S_IFREG)] * len(checks))
        self.assertEqual((opened, swapped, after),
                         (('open', True), ('swap',), ('fstat', stat.S_IFIFO)))

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFO required')
    def test_static_preflight_cli_refuses_fifo_substituted_after_lstat(self):
        # run-static-sqlite.py reaches read() only through this checker
        # preflight (see test_cargo_always_preflights_before_starting).
        target = self.home / 'config.toml'
        target.write_text('[build]\njobs=2\n', encoding='utf-8')
        driver = (
            'import importlib.util, os, sys\n'
            'script, target = sys.argv[1:]\n'
            "spec = importlib.util.spec_from_file_location('bound_sqlite', script)\n"
            'bound = importlib.util.module_from_spec(spec)\n'
            'spec.loader.exec_module(bound)\n'
            'real_open = os.open\n'
            'def substituting_open(name, flags, *rest):\n'
            '    if os.fspath(name) == target:\n'
            '        if not flags & os.O_NONBLOCK:\n'
            "            print('blocking open', flush=True)\n"
            '            os._exit(3)\n'
            '        os.unlink(target)\n'
            '        os.mkfifo(target)\n'
            "        print('substituted', flush=True)\n"
            '    return real_open(name, flags, *rest)\n'
            'os.open = substituting_open\n'
            "sys.argv = [script, '--check-loader-env', '--static-run']\n"
            'bound.main()\n')
        script = Path(__file__).with_name('check-bound-sqlite.py')
        result = subprocess.run([sys.executable, '-I', '-B', '-c', driver, str(script), str(target)],
                                env={'CARGO_HOME': str(self.home)}, capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (1, b'substituted\n'))
        self.assertEqual(result.stderr.strip(), b'Static build preflight refused inherited or configured overrides')
        self.assertTrue(stat.S_ISFIFO(os.lstat(target).st_mode))

    def test_open_hook_is_nonblocking_and_post_open_fifo_refuses(self):
        # Runs everywhere: pre-open lstat sees a regular file, post-open fstat
        # reports a FIFO. Windows has no O_NONBLOCK, so a synthetic bit stands in.
        target = self.home / 'config.toml'
        target.write_bytes(b'[build]\njobs=2\n')
        synthetic = None if hasattr(os, 'O_NONBLOCK') else 1 << 30
        with patch.object(bound.os, 'O_NONBLOCK', synthetic, create=True) if synthetic \
                else contextlib.nullcontext():
            with self.open_probe(target, nonblock=synthetic) as events:
                self.assertEqual(bound.read(target), b'[build]\njobs=2\n')
            self.assertEqual(events[-2:], [('open', True), ('fstat', stat.S_IFREG)])
            for mode in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR):
                with self.subTest(mode=mode), \
                        self.open_probe(target, fstat_mode=mode, nonblock=synthetic) as events, \
                        self.assertRaisesRegex(ValueError, 'regular file'):
                    bound.read(target)
                *checks, opened, after = events
                self.assertTrue(checks)
                self.assertEqual(checks, [('lstat', stat.S_IFREG)] * len(checks))
                self.assertEqual((opened, after), (('open', True), ('fstat', mode)))

    def test_malformed_target_cli_is_generic(self):
        script = Path(__file__).with_name('check-bound-sqlite.py')
        config = self.home / 'config.toml'
        for text in ['target=[]\n', 'target="private-fixture-marker"\n',
                     'target=42\n', '[target]\nnative=[]\n',
                     '[target]\nnative="private-fixture-marker"\n']:
            with self.subTest(text=text):
                config.write_text(text, encoding='utf-8')
                result = subprocess.run(
                    [sys.executable, '-I', '-B', str(script), '--check-loader-env'],
                    env={**os.environ, 'CARGO_HOME': str(self.home)},
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')
                self.assertEqual(result.stderr.strip(),
                                 b'Loader preflight refused inherited or configured overrides')
                self.assertNotIn(b'Traceback', result.stderr)
                self.assertNotIn(str(self.base).encode(), result.stderr)
                self.assertNotIn(b'private-fixture-marker', result.stderr)

    def test_malformed_and_non_table_config_refuse(self):
        for text in ['[env\n', 'env=[]\n']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.check_config('home', text)

    def test_reparse_metadata_refuses_before_read(self):
        fake = SimpleNamespace(parents=[], exists=lambda: True,
                               lstat=lambda: SimpleNamespace(st_mode=stat.S_IFDIR,
                                                             st_file_attributes=1024))
        with self.assertRaises(ValueError):
            bound.safe(fake)


static_spec = importlib.util.spec_from_file_location(
    "static_sqlite", Path(__file__).with_name("run-static-sqlite.py"))
static = importlib.util.module_from_spec(static_spec)
static_spec.loader.exec_module(static)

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
        with patch.object(static.subprocess, "run", return_value=result) as invoke, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(static.RunError, "^build exited with status 42$"):
                static.run("build", ["private command"], "private path", {})
        self.assertEqual(output.getvalue(), "Running build\n")
        self.assertEqual(invoke.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_only_arxd_libtest_gets_the_compile_time_override(self):
        self.assertEqual(static.BUILD, ["--package", "arxd", "--release", "--target",
                                        "x86_64-unknown-linux-musl", "--message-format=json"])
        self.assertEqual(static.HARNESS, ["test", "--locked", "--offline", "--no-run", "--lib",
                                          *static.BUILD, "--config", "profile.release.package.arxd.opt-level=0"])

    def test_artifact_identity_comes_from_cargo_messages(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as temporary:
            root = Path(temporary).resolve()
            release = root / static.TARGET / "release"
            release.mkdir(parents=True)
            daemon, harness, library = (release / name for name in ("daemon", "test-hash", "libsqlite3.a"))
            for path in (daemon, harness, library):
                path.touch(mode=0o700)
            metadata = {"packages": [{"name": "arxd", "id": "app"},
                                     {"name": "rusqlite", "id": "wrapper"},
                                     {"name": "libsqlite3-sys", "id": "sqlite"}],
                        "resolve": {"nodes": [{"id": "sqlite", "features": ["bundled"]}]}}

            def artifact(package, kind, *, test=False, executable=None, features=()):
                return {"reason": "compiler-artifact", "package_id": package,
                        "target": {"name": "arxd", "kind": [kind]},
                        "profile": {"test": test, "opt_level": "0" if test else "3"},
                        "executable": str(executable) if executable is not None else None,
                        "features": list(features)}

            daemon_art = artifact("app", "bin", executable=daemon)
            test_art = artifact("app", "lib", test=True, executable=harness)
            sqlite_art = artifact("sqlite", "lib", features=["bundled"])
            build = {"reason": "build-script-executed", "package_id": "sqlite", "out_dir": str(release)}
            wrapper = artifact("wrapper", "lib", features=["bundled", "modern_sqlite", "backup"])
            baseline = [daemon_art, test_art, sqlite_art, wrapper, build,
                        artifact("wrong", "lib", test=True, executable=daemon),
                        artifact("app", "lib")]
            for test, expected in ((False, daemon), (True, harness)):
                self.assertEqual(static.artifacts(metadata, baseline, release, test=test),
                                 (expected, library, ["bundled"]))
                for changed in (test_art if test else daemon_art, sqlite_art, wrapper):
                    for level in (None, "3" if changed is test_art else "0"):
                        profile = {**changed["profile"], "opt_level": level}
                        altered = [{**m, "profile": profile} if m is changed else m for m in baseline]
                        with self.subTest(test=test, package=changed["package_id"], level=level), \
                                self.assertRaisesRegex(static.RunError, "optimization level"):
                            static.artifacts(metadata, altered, release, test=test)

            outside = root / "outside"
            outside.touch()
            variants = (
                [m for m in baseline if m is not wrapper],
                [{**m, "features": [*m["features"], "load_extension"]} if m is wrapper else m
                 for m in baseline],
                [{**m, "features": ["bundled", "modern_sqlite"]} if m is wrapper else m
                 for m in baseline],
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
                                                           test=test).executable, expected)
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

    def test_release_daemon_entry_audit_pins_all_three_role_gates(self):
        image = Path("/scratch/target/x86_64-unknown-linux-musl/release/arxd")
        command = static.entry_audit_command(image)
        self.assertEqual(command[:4], [sys.executable, "-I", "-B",
                                       static.ROOT / "tools/ci/entry_verify/verify_entry.py"])
        self.assertEqual(command[4:], [
            image, "--allow-gate-write-symbol", "ARX_ENTRY_ROLE_GATE",
            "--gated-symbol", "arx_gated_service_run",
            "--role-gate", "arx_gated_service_run=arx_role_gate_service_run:1",
            "--gated-symbol", "arx_gated_stop_cleanup",
            "--role-gate", "arx_gated_stop_cleanup=arx_role_gate_stop_cleanup:2",
            "--gated-symbol", "arx_gated_b1_actor",
            "--role-gate", "arx_gated_b1_actor=arx_role_gate_b1_actor:4",
        ])
        candidate = static.Candidate(image, "0" * 64, image, "0" * 64)
        with patch.object(static, "run", return_value=b"private report") as invoke, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            static.check_entry("release arxd", candidate, "work", {"VAR": "x"})
        invoke.assert_called_once_with("release arxd pre-relocation entry audit", command,
                                       "work", {"VAR": "x"})
        self.assertNotIn("private", output.getvalue())
        self.assertIn("PASS release arxd pre-relocation entry audit", output.getvalue())
        with patch.object(static, "run", side_effect=static.RunError("audit exited with status 1")):
            with self.assertRaisesRegex(static.RunError, "^audit exited with status 1$"):
                static.check_entry("release arxd", candidate, "work", {})

    def test_both_images_retain_the_same_sqlite_bytes(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMP"]) as temporary:
            root = Path(temporary)

            def candidate(name, content):
                exe, archive = root / name, root / (name + ".a")
                exe.write_bytes(name.encode())
                archive.write_bytes(content)
                return static.Candidate(exe, static.sha256(exe), archive, static.sha256(archive))

            daemon = candidate("daemon", b"sqlite")
            harness = candidate("tests", b"sqlite")
            static.check_pair(daemon, harness)
            with self.assertRaisesRegex(static.RunError, "distinct"):
                static.check_pair(daemon, daemon)
            with self.assertRaisesRegex(static.RunError, "archives differ"):
                static.check_pair(daemon, candidate("other", b"different"))
            for path in (daemon.executable, harness.executable, daemon.archive, harness.archive):
                with self.subTest(path=path.name):
                    original = path.read_bytes()
                    path.write_bytes(b"changed")
                    with self.assertRaisesRegex(static.RunError, "artifacts changed"):
                        static.check_pair(daemon, harness)
                    path.write_bytes(original)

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

    def test_isolated_cases_run_exactly_once_on_same_test_executable(self):
        def fake_run(stage, command, cwd, env):
            self.assertEqual((command[0], command[1]), ("test-harness", stage))
            if stage in static.EXACT_CASES:
                self.assertIn("--exact", command)
                return libtest_output([(stage, "ok")]).encode()
            self.assertNotIn("--exact", command)
            _, count, ignored, required = next(suite for suite in static.SUITES if suite[0] == stage)
            rows = [(stage + name, "ignored") for name in ignored]
            rows += [(stage + name, "ok") for name in required]
            rows += [(stage + f"case_{i}", "ok") for i in range(count - len(rows))]
            return libtest_output(rows).encode()

        with patch.object(static, "run", side_effect=fake_run) as invoke, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            static.run_tests("test-harness", ".", {})
        self.assertEqual([call.args[0] for call in invoke.call_args_list],
                         [*(suite[0] for suite in static.SUITES), *static.EXACT_CASES])
        self.assertIn("PASS cluster SQLite suites 63 passed, 2 ignored", output.getvalue())
        for case in static.EXACT_CASES:
            with self.subTest(case=case), self.assertRaises(static.RunError):
                static.test_counts(libtest_output([(case + "_other", "ok")]),
                                   case, 1, set(), {""}, exact=True)


    def test_reads_file_backed_bytes_and_only_uses_relative_vfs_relocations(self):
        elf = ("  LOAD 0x000004 0x1000 0x1000 0x000008 0x000010 R 0x1000\n"
               "  1000 0000000000000008 R_X86_64_RELATIVE 1004\n"
               "  1004 0000000000000001 R_X86_64_64 other + 0\n")
        image = static.LinkedImage(io.BytesIO(b"skipcontents"), elf, "loader W 1004 4")
        self.assertEqual(image.read(0x1000, 8), b"contents")
        self.assertEqual(image.symbol("loader", "W"), (0x1004, 4))
        self.assertEqual(image.pointer(0x1000), 0x1004)
        with self.assertRaisesRegex(static.RunError, "no relative relocation"):
            image.pointer(0x1004)
        with self.assertRaisesRegex(static.RunError, "file-backed"):
            image.read(0x1008, 1)

    def test_linked_nm_accepts_blank_omitted_and_explicit_zero_sizes(self):
        for size in (" ", "", " 0"):
            with self.subTest(size=size):
                symbols = f"dlsym T 5bd80{size}\n"
                image = static.LinkedImage(io.BytesIO(), "", symbols)
                self.assertEqual(image.symbol("dlsym", "TtWw"), (0x5bd80, 0))

    def test_linked_nm_still_requires_unique_symbol_identity_and_type(self):
        for symbols, error in (
            ("dlsym T 5bd80 \ndlsym T 5bd81 0", "missing or ambiguous linked symbol"),
            ("__dlsym T 5bd80 0", "missing or ambiguous linked symbol"),
            ("dlsym T 5bd80\t", "missing or ambiguous linked symbol"),
            ("dlsym D 5bd80 ", "unexpected linked symbol type for dlsym"),
        ):
            with self.subTest(symbols=symbols), self.assertRaisesRegex(static.RunError, error):
                image = static.LinkedImage(io.BytesIO(), "", symbols)
                image.symbol("dlsym", "TtWw")

    def test_unix_loader_calls_bind_nm_symbols_to_exact_destinations(self):
        open_address, dlopen_address = 0x1000, 0x800
        head = bytes.fromhex("48 89 f7 be 02 01 00 00 e9")
        code = head + struct.pack("<i", dlopen_address - (open_address + len(head) + 4))
        size = len(code)
        elf = f"LOAD 0 {open_address:x} {open_address:x} {size:x} {size:x} RX 1"
        symbols = (
            f"unixDlOpen t {open_address:x} {size:x}\n"
            f"dlopen W {dlopen_address:x} 19\n"
            "dlerror T 900 31\n"
            "dlsym T 5bd80 \n"
            "dlclose W b00 23\n"
        )
        disassembly = {
            "unixDlError": "1010: call 900 <dlerror>",
            "unixDlSym": "1020: jmp 5bd80 <dlsym>",
            "unixDlClose": "1030: jmp b00 <dlclose>",
        }
        image = static.LinkedImage(io.BytesIO(code), elf, symbols)
        static.check_unix_loader_calls(image, disassembly.__getitem__)

        for wrapper, destination, target in (
            ("unixDlError", "900", "dlerror"),
            ("unixDlSym", "5bd80", "dlsym"),
            ("unixDlClose", "b00", "dlclose"),
        ):
            with self.subTest(wrapper=wrapper), self.assertRaisesRegex(
                static.RunError, f"unexpected linked Unix VFS call to {target}$"
            ):
                altered = {**disassembly, wrapper: disassembly[wrapper].replace(destination, "dead")}
                static.check_unix_loader_calls(image, altered.__getitem__)

    def test_unix_loader_requires_whole_filename_path_and_exact_signed_target(self):
        def check(code):
            elf = f"LOAD 0 1000 1000 {len(code):x} {len(code):x} RX 1"
            symbols = f"unixDlOpen t 1000 {len(code):x}\ndlopen W 800 19"
            static.check_filename_path(static.LinkedImage(io.BytesIO(code), elf, symbols))

        landing = bytes.fromhex("f3 0f 1e fa")
        for prefix in (b"", landing):
            head = prefix + bytes.fromhex("48 89 f7 be 02 01 00 00 e9")
            body = head + struct.pack("<i", 0x800 - (0x1000 + len(head) + 4))
            check(body)
            for index in range(len(body)):
                with self.subTest(prefix=prefix, index=index), self.assertRaises(static.RunError):
                    check(body[:index] + bytes([body[index] ^ 1]) + body[index + 1:])
            for invalid in (landing + landing + body, body + b"\x90", body[:-1]):
                with self.assertRaises(static.RunError):
                    check(invalid)

    @staticmethod
    def check_memdb(bodies):
        code = bytearray()
        symbols = []
        for name, body in zip(("Open", "Error", "Sym", "Close"), bodies, strict=True):
            symbols.append(f"memdbDl{name} t {0x1000 + len(code):x} {len(body):x}")
            code.extend(body)
        elf = f"LOAD 0 1000 1000 {len(code):x} {len(code):x} RX 1"
        static.check_memdb_forwarding(static.LinkedImage(io.BytesIO(code), elf, "\n".join(symbols)))

    def test_memdb_forwards_only_to_matching_lower_vfs_slots(self):
        for template in ("488b7f20 ff67{}", "488b4720 4889c7 ff60{}", "488b7f20 488b47{} ffe0"):
            for entry in ("", "f30f1efa"):
                bodies = [bytes.fromhex(entry + template.format(slot)) for slot in ("48", "50", "58", "60")]
                self.check_memdb(bodies)
                for i, body in enumerate(bodies):
                    for invalid in (bodies[i - 1], body.replace(b"\x20", b"\x28"), body + b"\x90"):
                        with self.subTest(template=template, i=i), self.assertRaises(static.RunError):
                            self.check_memdb([*bodies[:i], invalid, *bodies[i + 1:]])

    def test_gcc16_memdb_self_forwarding_is_exact(self):
        # Reconstruct the 126-byte functions from the Sentinel disassembly.
        # The eight early exits all land at +0x7c. The last je targets +7.
        bodies = []
        for load, compare, jump in (
            ("488b5748", "4839c2", "ffe2"), ("488b4f50", "4839c1", "ffe1"),
            ("488b4f58", "4839c1", "ffe1"), ("488b5760", "4839c2", "ffe2"),
        ):
            step = "488b7f20" + load + compare
            exits = "".join(step + "75" + disp for disp in ("68", "5b", "4e", "41", "34", "27", "1a", "0d"))
            bodies.append(bytes.fromhex("488d05f9ffffff" + exits + step + "748b" + jump))
        self.check_memdb(bodies)
        for i, body in enumerate(bodies):
            self.assertEqual(len(body), 126)
            for pos in range(len(body)):
                mutated = bytearray(body)
                mutated[pos] ^= 1
                with self.subTest(method=i, pos=pos), self.assertRaises(static.RunError):
                    self.check_memdb([*bodies[:i], mutated, *bodies[i + 1:]])
            for invalid in (bodies[i - 1], body[:-1], body + b"\x90", b"\xf3\x0f\x1e\xfa" + body):
                with self.subTest(method=i), self.assertRaises(static.RunError):
                    self.check_memdb([*bodies[:i], invalid, *bodies[i + 1:]])

    def test_musl_code_must_match_body_and_relocated_operand(self):
        body = b"\xe8" + bytes(4) + b"\xc3"
        target = 0x1050
        code = body[:1] + struct.pack("<i", target - 0x1005) + body[5:]
        elf = "LOAD 0x0 0x1000 0x1000 0x6 0x6 RX 0x1000"
        symbols = "loader t 1000 6"
        image = static.LinkedImage(io.BytesIO(code), elf, symbols)
        digest = static.hashlib.sha256(body).hexdigest()
        static.match_musl_code(image, "loader", 6, digest, {1: target})
        with self.assertRaisesRegex(static.RunError, "linked musl operand"):
            static.match_musl_code(image, "loader", 6, digest, {1: target + 1})
        altered = static.LinkedImage(io.BytesIO(code[:-1] + b"\x90"), elf, symbols)
        with self.assertRaisesRegex(static.RunError, "differs from pinned"):
            static.match_musl_code(altered, "loader", 6, digest, {1: target})

    def test_packaged_routes_require_exact_argv(self):
        unit = (Path(__file__).resolve().parents[1] / "packaging/linux/arxd.service").read_text()
        static.check_unit_routes(unit)
        for altered in (unit.replace("service run ", "service run-extra "),
                        unit.replace("service stop-cleanup ", "service stop "),
                        unit.replace("--unit-abi=d2-1", "--unit-abi=d2-2")):
            with self.assertRaisesRegex(static.RunError, "unexpected packaged"):
                static.check_unit_routes(altered)


if __name__ == '__main__':
    unittest.main()
