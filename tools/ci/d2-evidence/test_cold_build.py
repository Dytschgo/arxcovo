"""Offline synthetic tests only. No toolchain, Cargo, networking or product execution."""
from contextlib import redirect_stdout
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
import threading
import time
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("driver", Path(__file__).with_name("cold_build.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def header(kind):
    buf = bytearray(64)
    buf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, kind, 62, 1)
    struct.pack_into("<H", buf, 52, 64)
    return buf


def image(tag=0, flags=0x08000000, interp=False):
    buf = header(3)
    struct.pack_into("<QQ", buf, 24, 0x400100, 64)
    struct.pack_into("<HH", buf, 54, 56, 2)
    buf += struct.pack("<II6Q", 1, 5, 0, 0x400000, 0, 350, 350, 4096)
    buf += struct.pack("<II6Q", 3 if interp else 2, 4, 176, 0x4000b0, 0, 48, 48, 8)
    buf += struct.pack("<6Q", 0x6ffffffb, flags, tag, 0, 0, 0)
    return bytes(buf + d.SOURCE_ID + b"\0" * 80)


def ar_member(name, body):
    return (name.ljust(16) + b" " * 32 + str(len(body)).encode().ljust(10) + b"\x60\n" +
            body + b"\n" * (len(body) % 2))


OBJECT = (bytes(header(1)) + d.SOURCE_ID + b"\0sqlite3_arxcovo_qualify_main_v1\0"
          b"sqlite3_arxcovo_bound_abi_v1\0")
ARCHIVE = (b"!<arch>\n" + ar_member(b"/", b"index") +
           ar_member(b"//", b"1234567890abcdef-sqlite3.o/\n") + ar_member(b"/0", OBJECT))
LIST = ("\n".join(n + ": test" for n in d.TESTS) + "\n\n65 tests, 0 benchmarks\n").encode()
PASS = ("\nrunning 63 tests\n" + "".join("test " + n + " ... ok\n" for n in d.CASES) +
        "\ntest result: ok. 63 passed; 0 failed; 0 ignored; 0 measured; "
        "1120 filtered out; finished in 2.35s\n\n").encode()


def metadata(target):
    packages = []
    for name, version in (("arxd", "0.1.0"), ("cc", "1.11.1"), ("libsqlite3-sys", "0.35.0"),
                          ("rusqlite", "0.37.0"), ("ring", "0.17.14")):
        base = "crates/arxd" if name == "arxd" else "vendor/libsqlite3-sys-0.35.0"
        packages.append(dict(name=name, id=name, version=version, source=None, links="sqlite3",
                             manifest_path=str(Path.cwd()/base/"Cargo.toml")))
    return dict(version=1, packages=packages, workspace_root=str(Path.cwd()),
                workspace_members=["arxd"], target_directory=str(target),
                resolve={"nodes": [{"id": "libsqlite3-sys", "features": sorted(d.FEATURES)}]})


def messages(target, testing):
    release = target/d.TARGET/"release"
    exe = release/("deps/arxd-1234567890abcde0" if testing else "arxd")
    out = release/"build/libsqlite3-sys-0123456789abcdef/out"
    crate = Path.cwd()/"crates/arxd"
    return [
        dict(reason="build-script-executed", package_id="libsqlite3-sys", out_dir=str(out),
             linked_paths=["native=" + str(out)], linked_libs=["static=sqlite3"], env=[], cfgs=[]),
        dict(reason="compiler-artifact", package_id="libsqlite3-sys", executable=None,
             target={"name": "libsqlite3_sys", "kind": ["lib"]}, features=sorted(d.FEATURES)),
        dict(reason="compiler-artifact", package_id="arxd", fresh=False, executable=str(exe),
             filenames=[str(exe)], manifest_path=str(crate/"Cargo.toml"),
             target={"name": "arxd", "kind": ["lib" if testing else "bin"],
                     "src_path": str(crate/"src"/("lib.rs" if testing else "main.rs"))},
             profile={"test": testing, "opt_level": "3"}),
        {"reason": "build-finished", "success": True}]


def jsonl(rows):
    return b"".join(json.dumps(r).encode() + b"\n" for r in rows)


class Evidence(unittest.TestCase):
    def test_pinned_inventory_and_kill_parents(self):
        self.assertEqual(d.sha("\n".join(d.TESTS).encode()),
                         "c6ed0d3f673a7e5303f96a63ced9cac1cc640d9f5a852742da33db153be961fb")
        self.assertEqual([sum(n.startswith(p) for n in d.TESTS) for p in d.PREFIXES], [29, 18, 18])
        d.check_inventory(LIST)
        d.check_results(PASS)
        for name in d.FIXTURES:
            self.assertNotIn(name, d.CASES)
            with self.assertRaises(d.Refused):
                d.check_inventory(LIST.replace(name.encode(), b"unrelated"))
        for n in ("cluster::state_store::tests::four_process_kills_recover_exact_reference_and_next_index",
                  "cluster::log_store::tests::four_process_kills_recover_exact_pre_post_and_replay"):
            self.assertIn(n, d.CASES)
            with self.assertRaises(d.Refused):
                d.check_results(PASS.replace(n.encode(), d.CASES[0].encode()))

    def test_no_ignored_skipped_or_extra(self):
        for bad in [PASS.replace(b"... ok", b"... ignored", 1),
                    PASS.replace(b"0 failed", b"1 failed"), PASS + b"misc\n", b""]:
            with self.assertRaises(d.Refused):
                d.check_results(bad)

    def test_pie_refuses_loader_search_and_dependencies(self):
        d.static_pie(image())
        for tag in (1, 15, 29, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff):
            with self.assertRaises(d.Refused):
                d.static_pie(image(tag=tag))

    def test_pie_architecture_entry_flags_and_source(self):
        for bad in (image(flags=0), image(interp=True), image()[:202],
                    image().replace(d.SOURCE_ID, b"!"*len(d.SOURCE_ID)),
                    image()[:18]+b"\x03"+image()[19:], image()[:24]+bytes(8)+image()[32:]):
            with self.assertRaises(d.Refused):
                d.static_pie(bad)

    def test_real_member_required(self):
        self.assertEqual(d.archive(ARCHIVE), d.sha(OBJECT))
        for bad in (ARCHIVE[:-1], ARCHIVE + ar_member(b"sqlite3.o/", OBJECT),
                    ARCHIVE.replace(b"abi_v1", b"abi_v2"), ARCHIVE.replace(b"sqlite3.o", b"foreign.o"),
                    ARCHIVE.replace(b"\x7fELF", b"stub"), b"!<thin>\n"):
            with self.assertRaises(d.Refused):
                d.archive(bad)

    def test_graph_and_messages_reject_drift(self):
        target = Path(os.environ["TMP"])/"synthetic-target"
        obj = metadata(target)
        ids = d.graph(json.dumps(obj).encode(), target)
        obj["resolve"]["nodes"][0]["features"].append("loadable_extension")
        with self.assertRaises(d.Refused):
            d.graph(json.dumps(obj).encode(), target)
        with self.assertRaises(d.Refused):
            d.decode(b'{"key":1,"key":2}')
        for idx, key, value in [(0, "linked_paths", ["native=/elsewhere"]),
                                (0, "linked_libs", ["sqlite3"]), (0, "cfgs", ["other"]),
                                (1, "features", []), (2, "fresh", True), (2, "package_id", "cc"),
                                (2, "profile", {"test": False, "opt_level": "3"}),
                                (3, "success", False)]:
            rows = messages(target, True)
            rows[idx][key] = value
            with self.assertRaises(d.Refused):
                d.artifacts(jsonl(rows), ids, target, True)
        rows = messages(target, True)
        daemon = messages(target, False)[2]["executable"]
        rows[2].update(executable=daemon, filenames=[daemon])
        with self.assertRaises(d.Refused):
            d.artifacts(jsonl(rows), ids, target, True)
        with self.assertRaises(ValueError):
            d.artifacts(jsonl(rows[:2]+rows[1:]), ids, target, True)

    def test_real_python_subprocess_bounds(self):
        def run(code, budget=5):
            return d.invoke((*d.PY, "-c", code), dict(os.environ),
                            time.monotonic_ns()+int(budget*1e9), 64)
        self.assertEqual(run("print('ok')").strip(), b"ok")
        with self.assertRaisesRegex(d.Refused, "output-bound"):
            run("print('x'*100000)")
        with self.assertRaisesRegex(d.Refused, "exit"):
            run("raise SystemExit(1)")
        with self.assertRaisesRegex(d.Refused, "deadline"):
            run("import time; time.sleep(5)", 0.8)


def event(pid, program, *args, status="0", exit_code=0):
    def quoted(value):
        return '"' + "".join(f"\\x{n:02x}" for n in os.fsencode(value)) + '"'

    argv0 = "cc" if Path(program).name == "cc" else program
    vector = ", ".join(map(quoted, (argv0, *args)))
    line = f"{pid}   execve({quoted(program)}, [{vector}], 0x1abc /* 12 vars */) = {status}\n"
    if status == "0":
        line += f"{pid}   +++ exited with {exit_code} +++\n"
    return line.encode()


def links(output, actual="/usr/bin/ld", status="0", exit_code=0):
    return (event(1, "/usr/bin/cc", "-o", output) +
            event(2, d.COLLECT, "-o", output) +
            event(3, actual, "-o", output, status=status, exit_code=exit_code))


def resolve(name):
    return {"/usr/bin/cc": d.GCC, "/usr/bin/ld": d.LD}.get(name, Path(name))


class Links(unittest.TestCase):
    def setUp(self):
        self.target = Path(os.environ["TMP"])/"synthetic-target"
        self.output = self.target/d.TARGET/"release/deps/arxd-1234567890abcdef"
        self.deadline = time.monotonic_ns() + 5_000_000_000

    def check(self, trace):
        with mock.patch.object(d, "pin") as pin, mock.patch.object(d, "resolved_tool", resolve):
            result = d.observed_link(trace, self.target, self.deadline)
            pin.assert_called_once_with(d.LD, d.LD_SHA)
            return result

    def test_target_only_and_aliases(self):
        trace = (event(40, "/usr/bin/ld.lld", "-o", self.target/"release/deps/arxd-1234567890abcdef") +
                 event(41, "/usr/bin/ld", "-o", str(self.output) + ".rcgu.o") +
                 event(42, "/bin/rustc", 'escaped", "arg', "--out-dir", self.output.parent) +
                 event(1, "/sysroot/bin/cc", "-o", self.output, status="-1 ENOENT (No such file or directory)") +
                 event(1, "/staged/bin/cc", "-o", self.output, status="-1 ENOENT (No such file or directory)") +
                 links(self.output))
        self.assertEqual(self.check(trace), self.output)
        direct = self.output.parent.parent/"arxd"
        self.assertEqual(self.check(links(direct, d.LD)), direct)

    def test_present_bfd_cannot_cover_wrong_actual_linker_or_fallback(self):
        good = links(self.output)
        bad = links(self.output, "/bin/ld.lld")
        for case in (bad, bad + good, good + bad, good + good,
                     event(9, "/other/cc", "-o", self.output, status="-1 ENOENT (missing)") + good,
                     event(1, "/staged/bin/cc", "-o", self.output, "-fuse-ld=lld",
                           status="-1 ENOENT (missing)") + good,
                     links(self.output, exit_code=1), links(self.output, status="-1 ENOENT (missing)") + good,
                     good + event(4, "/other/tool", "--output=" + str(self.output)),
                     good + event(4, "/other/tool", "-o" + str(self.output)),
                     good + event(4, "/other/tool", "@opaque"),
                     good + event(4, "/usr/bin/ld", "-o", self.output, "-o", "different"),
                     good + event(4, "/usr/bin/ld", "-o", self.output.with_name("arxd-"+"f"*16)),
                     event(1, d.GCC, "-o", self.output) + event(2, d.COLLECT, "-o", self.output) +
                     event(3, d.LD, "-o", self.output.parent.parent/"arxd")):
            with self.assertRaises(d.Refused):
                self.check(case)

    def test_missing_malformed_or_unbounded(self):
        good = links(self.output)
        for case in (b"", good[:-1], good.rsplit(b"\n", 2)[0]+b"\n",
                     good.replace(b"execve(", b"execveat("), good.replace(b'"],', b'"...],'),
                     good.replace(b'= 0', b'<unfinished ...>'), event(3, d.LD, "-o", "elsewhere")):
            with self.assertRaises((d.Refused, ValueError)):
                self.check(case)
        with mock.patch.object(d, "TRACE_LIMIT", len(good)-1), self.assertRaises(d.Refused):
            self.check(good)
        self.deadline = 1
        with self.assertRaisesRegex(d.Refused, "deadline"):
            self.check(good)

    def test_tool_pins_before_launch_and_real_alias_resolution(self):
        with mock.patch.object(d, "invoke") as run, mock.patch.object(d, "read_file", return_value=b"wrong"):
            with self.assertRaisesRegex(d.Refused, "link-tool"):
                d.traced_build(("cargo", "build"), {}, self.deadline, 1)
            run.assert_not_called()
            with self.assertRaisesRegex(d.Refused, "link-tool"):
                d.pin(d.LD, d.LD_SHA)
        with mock.patch.object(Path, "resolve", return_value=d.LD) as actual:
            self.assertEqual(d.resolved_tool(str(self.target)), d.LD)
            actual.assert_called_once_with(strict=True)
        with self.assertRaises(d.Refused):
            d.resolved_tool("ld")


class BuildStderr(unittest.TestCase):
    def test_representative_errors_emit_only_reviewed_values(self):
        stderr = (
            b"error[E0308]: private-synthetic type mismatch\n"
            b"  error[E0432]: unresolved import private-synthetic\r\n"
            b"warning: note with error[E1234]: private-synthetic\n"
            b"error[E03080]: malformed code\n"
            b"error: could not compile \x60arxd\x60 (bin \"private-synthetic\")\n"
            b"error: could not compile \x60arxd-private-synthetic\x60\n"
            b"error: failed to run custom build command for \x60libsqlite3-sys v0.35.0 (/private-synthetic)\x60\n"
            b"  cargo:warning=/private-synthetic/sqlite3.c:12:7: fatal error: asm/errno.h: No such file or directory\n"
            b"  error occurred in cc-rs: command did not execute successfully: /private-synthetic\n"
            b"error: linking with \x60cc\x60 failed: exit status: 1\n"
            b"  = note: /private-synthetic/ld: cannot find -lprivate-synthetic: No such file or directory\n"
            b"/private-synthetic/ld: cannot find /private-synthetic/crti.o: No such file or directory\n"
            b"/private-synthetic/ld: undefined reference to \x60private-synthetic\x27\n"
            b"/private-synthetic/ld: relocation truncated to fit: private-synthetic\n"
            b"error: linker \x60/private-synthetic/gcc\x60 not found\n"
            b"strace: private-synthetic"
        )
        self.assertEqual(d.classify_stderr(io.BytesIO(stderr)), {
            "classes": ["build-script", "c-compiler-command", "c-compiler-error", "c-header-missing",
                        "linker-failed", "linker-missing-library", "linker-missing-startup-object",
                        "linker-relocation",
                        "linker-unavailable", "linker-undefined-symbol", "rust-error", "tracer-error"],
            "crates": ["arxd", "libsqlite3-sys"],
            "rust_codes": ["E0308", "E0432"],
        })

    def test_large_stderr_does_not_block_stdout_or_retain_large_lines(self):
        out_read, out_write = os.pipe()
        err_read, err_write = os.pipe()
        writer_errors = []
        rust_codes = ["E0004", "E0034", "E0053", "E0061", "E0106", "E0119", "E0277",
                     "E0282", "E0308", "E0382", "E0425", "E0432", "E0599"]
        oversize = b"x" * (d.STDERR_LINE_LIMIT + 1) + b"error[E9999]: private-synthetic\n"

        def write():
            try:
                with os.fdopen(out_write, "wb") as out, os.fdopen(err_write, "wb") as err:
                    # The stdout writer stays open while stderr exceeds the pipe capacity.
                    err.write(oversize)
                    err.write(b"private-synthetic\n" * 100_000)
                    for code in rust_codes:
                        err.write(f"error[{code}]: private-synthetic\n".encode())
                    err.flush()
                    out.write(b"private-synthetic stdout")
            except OSError as exc:
                writer_errors.append(exc)

        writer = threading.Thread(target=write, daemon=True)
        with os.fdopen(out_read, "rb") as out, os.fdopen(err_read, "rb") as err:
            proc = mock.Mock(stdout=out, stderr=err)
            proc.wait.return_value = proc.poll.return_value = 101
            deadline = time.monotonic_ns() + 10_000_000_000
            with mock.patch.object(d.subprocess, "Popen", return_value=proc) as popen:
                writer.start()
                with self.assertRaises(d.BuildExit) as failure:
                    d.invoke(("synthetic",), {}, deadline, 1024, classify=True)
            self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.PIPE)
            self.assertEqual(popen.call_args.kwargs["stdout"], subprocess.PIPE)
        writer.join(1)
        self.assertFalse(writer.is_alive())
        self.assertFalse(writer_errors)
        self.assertEqual(str(failure.exception), "exit")
        self.assertEqual(failure.exception.summary, {
            "returncode": 101, "classes": ["rust-error"], "crates": [],
            "rust_codes": rust_codes[:8],
        })

    def test_success_signal_timeout_and_stdout_cap(self):
        for status, stdout, expected in (
            (0, b"cargo JSON stdout", None),
            (-9, b"", d.BuildExit),
            (subprocess.TimeoutExpired("private-synthetic", 1), b"", d.Refused),
            (0, b"x" * 33, d.Refused),
        ):
            with self.subTest(status=status, size=len(stdout)):
                proc = mock.Mock(stdout=io.BytesIO(stdout),
                                 stderr=io.BytesIO(b"error[E0308]: private-synthetic\n"))
                proc.poll.return_value = 0
                if isinstance(status, Exception):
                    proc.wait.side_effect = status
                else:
                    proc.wait.return_value = status
                deadline = time.monotonic_ns() + 5_000_000_000
                with mock.patch.object(d.subprocess, "Popen", return_value=proc):
                    if expected is None:
                        self.assertEqual(d.invoke(("synthetic",), {}, deadline, 32, classify=True), stdout)
                        continue
                    with self.assertRaises(expected) as failure:
                        d.invoke(("synthetic",), {}, deadline, 32, classify=True)
                if status == -9:
                    self.assertEqual(failure.exception.summary["returncode"], -9)
                else:
                    reason = "output-bound" if status == 0 else "deadline"
                    self.assertEqual(str(failure.exception), reason)
                    self.assertIs(type(failure.exception), d.Refused)


class Sequence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=os.environ["TMP"])
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.target = self.root/"target"
        for sub in ("home", "tmp", "cargo", "target"):
            (self.root/sub).mkdir()
        self.env = dict(HOME=str(self.root/"home"), TMPDIR=str(self.root/"tmp"),
                        CARGO_HOME=str(self.root/"cargo"), CARGO_TARGET_DIR=str(self.target),
                        PATH=str(self.root/"bin"), LANG="C", LC_ALL="C", CARGO_BUILD_JOBS="2",
                        CC_x86_64_unknown_linux_musl="staged-gcc", AR_x86_64_unknown_linux_musl="ar",
                        D2_DEADLINE_NS=str(time.monotonic_ns()+30_000_000_000))
        self.calls = []
        self.break_on = None
        self.build_failure = None
        self.staged = {}
        self.copy = False
        self.actual = "/usr/bin/ld"

    def fake_command(self, args, env, deadline, limit, merge=False, *, pass_fds=(), classify=False):
        self.assertEqual(classify, bool(pass_fds))
        if pass_fds:
            self.assertFalse(merge)
            self.assertEqual(args[0], str(d.TRACE))
            self.assertIn("--trace=execve,execveat", args)
            self.assertNotIn("-v", args)
            self.assertEqual(args[args.index("-o")+1], f"/proc/self/fd/{pass_fds[0]}")
            args = args[args.index("--")+1:]
            self.assertIn(args[:2], [("cargo", "build"), ("cargo", "test")])
        self.calls.append(args)
        self.assertEqual(deadline, int(self.env["D2_DEADLINE_NS"]))
        self.assertEqual(env["TMP"], env["TMPDIR"])
        if self.break_on == len(self.calls):
            raise OSError("private-synthetic-path/never-echo")
        if args == d.LOADER:
            self.assertTrue(merge)
            return b"........\n------\nRan 8 tests in 0.201s\n\nOK\n"
        if args == d.CHECK + ("--check-loader-env",):
            return b"PASS: caller/config loader preflight; trusted Cargo\n"
        if args[0] == "cargo":
            self.assertEqual(self.calls[-3:-1], [d.LOADER, d.CHECK + ("--check-loader-env",)])
            self.assertIn("--locked", args)
            if args[1] == "fetch":
                self.assertEqual(args, ("cargo", "fetch", "--locked"))
                return b""
            self.assertIn("--offline", args)
            self.assertEqual(limit, 20_000_000)
            if args[1] == "metadata":
                self.assertEqual(args[-2:], ("--format-version", "1"))
                self.staged["metadata.json"] = json.dumps(metadata(self.target)).encode()
                return self.staged["metadata.json"]
            test = args[1] == "test"
            if self.build_failure is not None and self.build_failure == args[1]:
                summary = d.classify_stderr(io.BytesIO(
                    b"error: could not compile \x60arxd\x60 (private-synthetic)\n"
                    b"error[E0308]: private-synthetic"
                ))
                raise d.BuildExit(101, summary)
            self.assertIn("--release", args)
            self.assertEqual(args[args.index("--target")+1], d.TARGET)
            self.assertIn("--message-format=json-render-diagnostics", args)
            self.assertEqual(args[args.index("-p")+1], "arxd")
            if test:
                self.assertIn("--lib", args)
                self.assertIn("--no-run", args)
            else:
                self.assertEqual(args[args.index("--bin")+1], "arxd")
            rows = messages(self.target, test)
            out = Path(rows[0]["out_dir"])
            out.mkdir(parents=True, exist_ok=True)
            (out/"libsqlite3.a").write_bytes(ARCHIVE)
            exe = Path(rows[2]["executable"])
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.write_bytes(image() + bytes([int(test)]))
            linked = exe if test else exe.parent/"deps/arxd-0123456789abcdef"
            if not test:
                linked.parent.mkdir(exist_ok=True)
                if self.copy:
                    linked.write_bytes(exe.read_bytes())
                else:
                    linked.hardlink_to(exe)
            os.write(pass_fds[0], links(linked, self.actual))
            self.staged["tests.jsonl" if test else "daemon.jsonl"] = jsonl(rows)
            return jsonl(rows)
        if args[:len(d.CHECK)] == d.CHECK:
            self.assertEqual(args[-1], "--self-test")
            for flag in ("--metadata", "--build-messages"):
                p = Path(args[args.index(flag)+1])
                self.assertEqual(p.read_bytes(), self.staged[p.name])
            return (b"PASS: 28 members, four patched hashes, Cargo path/lock/features/config; "
                    b"33 pure inventory negative controls\n")
        self.assertEqual(args[0], messages(self.target, True)[2]["executable"])
        if args[1] == "--list":
            self.assertEqual(args[-3:], d.PREFIXES)
            return LIST
        self.assertEqual(args[1], "--exact")
        self.assertEqual(list(args[-63:]), d.CASES)
        return PASS

    def exercise(self):
        # Synthetic Linux file modes on the Windows scratch filesystem.
        plain = d.plain

        def modes(path):
            st = plain(path)
            kind = stat.S_IFDIR if stat.S_ISDIR(st.st_mode) else stat.S_IFREG
            return os.stat_result((kind | 0o700, st.st_ino, st.st_dev, st.st_nlink, 1001, *st[5:]))

        stdout = io.StringIO()
        with mock.patch.object(d, "pin") as pins, mock.patch.object(d, "resolved_tool", resolve), \
             mock.patch.object(d, "invoke", self.fake_command), \
             mock.patch.object(d, "plain", modes), mock.patch.object(sys, "platform", "linux"), \
             mock.patch.object(os, "getuid", return_value=1001, create=True), \
             redirect_stdout(stdout):
            code = d.Diagnostic().main([str(self.root)], self.env.copy())
        self.pins = pins.call_args_list
        result = stdout.getvalue()
        self.assertNotIn("private-synthetic", result)
        self.assertNotIn(str(self.root.name), result)
        self.assertFalse(list(self.root.glob("cold-*")))
        return code, json.loads(result)

    def test_full_order_and_both_self_tests(self):
        code, facts = self.exercise()
        self.assertEqual(code, 0, facts)
        self.assertEqual([a[1] for a in self.calls if a[0] == "cargo"],
                         ["fetch", "metadata", "build", "test"])
        self.assertEqual(len(self.calls), 16)
        self.assertEqual([facts[k] for k in ("loader_pairs", "self_tests", "listed",
                                            "passed", "kill_parents")], [4, 2, 65, 63, 2])
        self.assertNotEqual(facts["daemon_elf_sha256"], facts["tests_elf_sha256"])
        self.assertNotIn("build_failure", facts)

        self.assertEqual(self.pins, [mock.call(d.TRACE, d.TRACE_SHA), mock.call(d.LD, d.LD_SHA),
                                     mock.call(d.LD, d.LD_SHA)] * 2)
        for label in ("daemon", "tests"):
            self.assertEqual(facts[label + "_linker"], {"path": str(d.LD), "sha256": d.LD_SHA,
                                                        "strace_sha256": d.TRACE_SHA})

    def test_traced_failure_reports_only_summary_and_stops(self):
        for command, phase, calls, self_tests in (("build", "daemon", 9, 0), ("test", "tests", 13, 1)):
            with self.subTest(phase=phase):
                self.build_failure = command
                code, facts = self.exercise()
                self.assertEqual((code, facts["first_failure"], facts["reason"]), (1, phase, "exit"))
                self.assertEqual(facts["build_failure"], {
                    "returncode": 101, "classes": ["rust-error"], "crates": ["arxd"],
                    "rust_codes": ["E0308"],
                })
                self.assertEqual(len(self.calls), calls)
                self.assertEqual(facts["self_tests"], self_tests)
                self.assertNotIn(phase + "_linker", facts)
                self.assertNotIn(phase + "_json_sha256", facts)
                self.calls.clear()

    def test_byte_identical_copy_is_not_the_observed_object(self):
        self.copy = True
        code, facts = self.exercise()
        self.assertEqual((code, facts["reason"]), (1, "link-artifact"))
        self.assertNotIn("daemon_linker", facts)

    def test_other_linker_with_pinned_bfd_present_stops_before_tests(self):
        self.actual = "/private-synthetic/ld.lld"
        code, facts = self.exercise()
        self.assertEqual((code, facts["reason"], len(self.calls)), (1, "link-selection", 9))
        self.assertIn(mock.call(d.LD, d.LD_SHA), self.pins)
        self.assertNotIn("daemon_linker", facts)

    def test_first_failure_stops_without_raw_exception(self):
        self.break_on = 10
        code, facts = self.exercise()
        self.assertEqual((code, facts["first_failure"], len(self.calls)), (1, "daemon-verify", 10))
        self.assertIn("driver_ms", facts)
        self.assertNotIn("passed", facts)

    def test_loader_failure_blocks_fetch(self):
        self.break_on = 2
        self.assertEqual(self.exercise()[1]["first_failure"], "fetch-loader-check")
        self.assertEqual(len(self.calls), 2)

    def test_invalid_deadlines_do_not_start(self):
        for value in ("", "1", "-1", "bad", str(time.monotonic_ns()+790_000_000_000)):
            self.env["D2_DEADLINE_NS"] = value
            self.assertEqual(self.exercise()[1]["reason"], "deadline")
        self.assertFalse(self.calls)

    def test_dirty_environment_cold_root_and_config(self):
        for bad in ("CFLAGS", "RUSTFLAGS", "ld_preload", "CC", "CARGO_BUILD_RUSTC_WRAPPER"):
            self.env[bad] = "private-synthetic"
            self.assertEqual(self.exercise()[1]["reason"], "environment")
            del self.env[bad]
        (self.target/"stale").touch()
        self.assertEqual(self.exercise()[1]["reason"], "cold-target")
        (self.root/"cargo/config.toml").touch()
        with self.assertRaisesRegex(d.Refused, "config"):
            d.no_config(self.env)
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main()
