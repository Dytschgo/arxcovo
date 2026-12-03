"""Synthetic tests for the off-host receiver, signer, forced command, and relay."""

import ctypes
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer_files
import observer_sign
from observer_files import Refused, deadline_from_file, monotonic_ms, publish_noreplace
from observer_receive import Listeners, Row, compact, external_rows, local_targets, run_tags
from observer_sign import clock_map, enrolled_signer, message, openssl_verify, write_armed

HERE = Path(__file__).resolve().parent


def target(case="OnLink", transport="Tcp", destination="192.0.2.4:40800"):
    return dict(case=case, transport=transport, destination=destination, identity=[1] * 32)


def wait_for(get):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = get()
        if result:
            return result
        time.sleep(0.025)
    raise AssertionError("fixture did not make progress")


class ReceiverTests(unittest.TestCase):
    def test_full_plan_required_and_local_assignments_bound(self):
        public = target("Public")
        lan = target()
        request = dict(mode="open", policy=[2] * 32, topology=[3] * 32, targets=[lan, public])
        plan = dict(policy=request["policy"], topology=request["topology"], host_port=None,
                    targets=[dict(target=lan, receiver="local"), dict(target=public, receiver="unmet")])
        with self.assertRaisesRegex(Refused, "unmet receivers at rows 1"):
            local_targets(plan, request)
        plan["targets"][1]["receiver"] = "local"
        with self.assertRaisesRegex(Refused, "requires independent external"):
            local_targets(plan, request)
        plan["targets"][1]["receiver"] = "external"
        self.assertEqual(local_targets(plan, request), {0: ("Tcp", "192.0.2.4", 40800)})
        with self.assertRaisesRegex(Refused, "differs from request"):
            local_targets(plan, dict(request, targets=[target(destination="192.0.2.5:40800"), public]))
        with self.assertRaisesRegex(Refused, "differs from plan"):
            local_targets(plan, dict(request, host_port=40801))
        wildcard = target(destination="0.0.0.0:40800")
        plan["targets"][0]["target"] = wildcard
        with self.assertRaisesRegex(Refused, "concrete LAN unicast"):
            local_targets(plan, dict(request, targets=[wildcard, public]))

    def test_counts_are_gated_by_observed_controls_and_confirmed_attempt(self):
        row = Row(target())
        with self.assertRaisesRegex(Refused, "prior before"):
            row.step("open", 10)
        with self.assertRaisesRegex(Refused, "outside its phase"):
            row.receive("guest", 11)
        row.receive("before", 12)
        row.step("open", 13)
        row.receive("guest", 14)
        with self.assertRaisesRegex(Refused, "duplicate"):
            row.receive("guest", 15)
        with self.assertRaisesRegex(Refused, "confirmed attempt"):
            row.step("close", 16)
        row.step("attempt", 17)
        row.step("close", 18)
        row.receive("after", 19)
        self.assertEqual(row.report(5, 1, 15, 25), dict(target=target(), before_ms=17, between_ms=[18, 23],
                                                         after_ms=24, before=1, attempts=1, arrivals=1, after=1))
        with self.assertRaisesRegex(Refused, "outside the correlated window"):
            row.report(5, 2, 16, 25)

    def test_external_rows_cannot_replace_or_omit_local_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            capture = dict(run=[1] * 16, boot=[2] * 16, generation=3, nonce=[4] * 16)
            request = dict(capture, targets=[target(), target("Public")])
            external = dict(capture, route_change={}, observations=[])
            file = root / "external.json"
            file.write_bytes(compact(external))
            with self.assertRaisesRegex(Refused, "external row count"):
                external_rows(root, request, {0: Row(target())})
            external["observations"].append(dict(index=0, observation={}))
            file.write_bytes(compact(external))
            with self.assertRaisesRegex(Refused, "external row index"):
                external_rows(root, request, {0: Row(target())})

    @unittest.skipUnless(os.environ.get("ARX_OBSERVER_SOCKET_TEST") == "1", "Linux CI loopback only")
    def test_listeners_count_only_the_tag_on_the_exact_socket(self):
        raw = b"test request bytes"
        rows = {0: Row(target()), 1: Row(target(transport="Udp"))}
        assignments = {0: ("Tcp", "127.0.0.1", 0), 1: ("Udp", "127.0.0.1", 0)}
        tags = run_tags(raw, assignments)
        with ExitStack() as stack:
            # Bind disposable loopback ports in the test harness only.
            listeners = Listeners(stack, assignments, tags, rows)
            listeners.active = True
            sockets = {key.data[0]: key.fileobj.getsockname() for key in listeners.selector.get_map().values()}

            def collect_until(condition):
                def poll():
                    listeners.poll()
                    return condition()
                wait_for(poll)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(tags[0][0], sockets["Udp"])
                listeners.poll()
                self.assertFalse(rows[1].before)
                sender.sendto(tags[1][0], sockets["Udp"])
                collect_until(lambda: rows[1].before)
            with socket.create_connection(sockets["Tcp"], timeout=2) as sender:
                payload = tags[0][0]
                sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sender.sendall(payload[:7])
                collect_until(lambda: any(prefix == payload[:7] for prefix, _ in listeners.connections.values()))
                self.assertFalse(rows[0].before)
                sender.sendall(payload[7:])
                collect_until(lambda: rows[0].before)
            self.assertEqual((len(rows[0].before), len(rows[1].before)), (1, 1))


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def gate(self, command, data=b""):
        env = dict(os.environ, SSH_ORIGINAL_COMMAND=command)
        return subprocess.run([sys.executable, "-I", "-B", str(HERE / "observer_gate.py"),
                               "--root", str(self.root)], input=data, env=env, capture_output=True, timeout=10)

    def test_gate_only_moves_bounded_files_without_replacing(self):
        result = self.gate("new")
        self.assertEqual(result.returncode, 0, result.stderr)
        run_id = result.stdout.decode().strip()
        run = self.root / "runs" / run_id
        self.assertEqual(self.gate(f"get armed {run_id}").returncode, 3)
        for command in ("sh", f"get ../key {run_id}", "put request ../../key",
                        f"put external {run_id}", f"put started {run_id}", f"put clock {run_id}"):
            self.assertEqual(self.gate(command, b"{}").returncode, 2, command)
        self.assertEqual(self.gate(f"put request {run_id}", b"x" * (256 * 1024 + 1)).returncode, 2)
        self.assertEqual(self.gate(f"put request {run_id}", b"request").returncode, 0)
        self.assertEqual(self.gate(f"put request {run_id}", b"second").returncode, 2)
        self.assertEqual((run / "request.json").read_bytes(), b"request")
        publish_noreplace(run / "out" / "armed.sig", b"x" * 64)
        self.assertEqual(self.gate(f"get armed {run_id}").stdout, b"x" * 64)
        (run / "out" / "capture.bin").write_bytes(b"x" * 64)
        self.assertEqual(self.gate(f"get capture {run_id}").returncode, 2)

    def test_expired_request_refuses_before_accessing_a_key(self):
        stale = self.root / "request.json"
        stale.write_bytes(b"{}")
        earlier = time.time() - 121
        os.utime(stale, (earlier, earlier))
        with self.assertRaisesRegex(Refused, "expired"):
            deadline_from_file(stale, 120)
        with self.assertRaisesRegex(Refused, "deadline expired"):
            write_armed(self.root, None, None, b"{}", monotonic_ms() - 1)

    def test_clock_agreement_and_uncertainty(self):
        sampled = {"samples": [dict(pc_before_ms=t, observer_ms=t - 90, pc_after_ms=t + 10)
                               for t in range(200, 360, 20)]}
        clock = self.root / "clock.json"
        clock.write_bytes(compact(sampled))
        self.assertEqual(clock_map(self.root, {"origin_uptime_ms": 100}), (-5, 22))
        # A one-tick change between samples must fit the uncertainty bound.
        sampled["samples"][-1]["observer_ms"] += 16
        clock.write_bytes(compact(sampled))
        self.assertEqual(clock_map(self.root, {"origin_uptime_ms": 100}), (-13, 14))
        sampled["samples"][-1]["observer_ms"] += 100
        clock.write_bytes(compact(sampled))
        with self.assertRaisesRegex(Refused, "disagree"):
            clock_map(self.root, {"origin_uptime_ms": 100})

    @unittest.skipUnless(hasattr(os, "getuid") and os.getuid() != 0, "Linux unprivileged keygen")
    def test_throwaway_keygen_and_signature_never_replace_existing_files(self):
        binary = self.root / "bin"
        binary.mkdir()
        signer_cli = binary / "observer_sign.py"
        signer_cli.write_text("raise SystemExit(9)\n", encoding="utf-8")
        command = ["sh", str(HERE / "observer-keygen.sh"), str(self.root)]
        failed = subprocess.run(command, capture_output=True, timeout=15)
        self.assertEqual(failed.returncode, 9, failed.stderr)
        self.assertFalse((self.root / "key").exists())
        self.assertFalse(list(self.root.glob(".keygen.*")))

        for name in ("observer_files.py", "observer_sign.py"):
            shutil.copyfile(HERE / name, binary / name)
        (self.root / "out").mkdir()
        subprocess.run(command, check=True, capture_output=True, timeout=15)
        pem = self.root / "key" / "observer-ed25519.pem"
        pub = self.root / "key" / "observer-public.json"
        original = pem.read_bytes()
        original_public = pub.read_bytes()
        self.assertEqual(pem.stat().st_mode & 0o777, 0o400)
        self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=15).returncode, 0)
        self.assertEqual(pem.read_bytes(), original)
        self.assertEqual(pub.read_bytes(), original_public)
        raw = b'{"test":"synthetic"}'
        write_armed(self.root, pem, pub, raw, monotonic_ms() + 10_000)
        signature = (self.root / "out" / "armed.sig").read_bytes()
        signer = enrolled_signer(pub)
        self.assertTrue(openssl_verify(signer, message(b"armed", raw, b""), signature))
        self.assertFalse(openssl_verify(signer, message(b"armed", raw + b" ", b""), signature))
        with self.assertRaises(FileExistsError):
            write_armed(self.root, pem, pub, raw + b" ", monotonic_ms() + 10_000)
        self.assertEqual((self.root / "out" / "armed.sig").read_bytes(), signature)


class SignerCliTests(unittest.TestCase):
    def test_pubkey_reports_the_timed_out_phase_without_child_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key, public = root / "key.pem", root / "pub.json"
            observer_sign.create_key(key)
            for phase in ("version", "pkey"):
                with self.subTest(phase=phase):
                    def fail_phase(args, **kwargs):
                        self.assertEqual(kwargs["timeout"], 10)
                        if args[1] == phase:
                            raise subprocess.TimeoutExpired(["private command"], kwargs["timeout"],
                                                            output=b"private stdout", stderr=b"private stderr")
                        self.assertEqual(args[1], "version")
                        return subprocess.CompletedProcess(args, 0, stdout=b"OpenSSL 3.fixture")

                    with (mock.patch.object(observer_sign, "openssl", return_value="openssl"),
                          mock.patch.object(subprocess, "run", side_effect=fail_phase)):
                        with self.assertRaisesRegex(
                                SystemExit, rf"^observer_sign: refused: openssl {phase}: TimeoutExpired after \d+ ms$"):
                            observer_sign.main(["pubkey", str(key), str(public)])
                    self.assertFalse(public.exists())

    def test_live_armed_signing_opens_the_key_once_and_uses_held_bytes_after_a_swap(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "out").mkdir()
            key, public = root / "key.pem", root / "pub.json"
            pem = observer_sign.create_key(key)
            signer, _ = observer_sign.publish_public_key(pem, public)
            replacement = root / "replacement.pem"
            other_signer = observer_sign.raw_public_key(observer_sign.create_key(replacement))
            run = subprocess.run
            seen = []

            def check_command(args, **kwargs):
                self.assertFalse(any(key.name in str(arg) for arg in args), "OpenSSL received the key path")
                result = run(args, **kwargs)
                if args[1] == "pkey":
                    self.assertTrue(kwargs.get("input") == pem, "public derivation did not receive the held bytes")
                    replacement.replace(key)
                    seen.append("derive")
                if args[1] == "pkeyutl" and "-sign" in args:
                    self.assertTrue(kwargs.get("input") == pem, "signing did not receive the held bytes")
                    seen.append("sign")
                return result

            raw = b"synthetic request bytes"
            with (mock.patch.object(observer_files, "_private_key_handle", wraps=observer_files._private_key_handle)
                  as key_opens, mock.patch.object(subprocess, "run", side_effect=check_command)):
                write_armed(root, key, public, raw, monotonic_ms() + 10_000)
            key_opens.assert_called_once_with(key, None)
            self.assertEqual(seen, ["derive"] if os.name == "nt" else ["derive", "sign"])
            signature = (root / "out" / "armed.sig").read_bytes()
            signed = message(b"armed", raw, b"")
            self.assertTrue(openssl_verify(signer, signed, signature))
            self.assertFalse(openssl_verify(other_signer, signed, signature))

    def test_live_signer_refuses_keys_with_extra_links_or_broad_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key = root / "key.pem"
            observer_sign.create_key(key)
            extra = root / "link.pem"
            os.link(key, extra)
            with self.assertRaisesRegex(Refused, "single-link file identity"):
                observer_sign.read_private_key(key, observer_sign.MAX_KEY_BYTES)
            extra.unlink()
            if os.name == "nt":
                subprocess.run(["icacls", str(key), "/grant", "*S-1-1-0:(R)"],
                               check=True, capture_output=True, timeout=10)
            else:
                key.chmod(0o644)
            with self.assertRaisesRegex(Refused, "owner-only"):
                observer_sign.read_private_key(key, observer_sign.MAX_KEY_BYTES)

    def test_live_signer_refuses_a_key_behind_a_directory_link(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ordinary = root / "ordinary"
            ordinary.mkdir()
            key = ordinary / "key.pem"
            observer_sign.create_key(key)
            self.assertTrue(observer_sign.read_private_key(key, observer_sign.MAX_KEY_BYTES))
            link = root / "link"
            if os.name == "nt":
                subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(ordinary)],
                               check=True, capture_output=True, timeout=10)
            else:
                link.symlink_to(ordinary, target_is_directory=True)
            with self.assertRaises((OSError, Refused)):
                observer_sign.read_private_key(link / key.name, observer_sign.MAX_KEY_BYTES)

    def test_all_signer_subcommands_execute_with_a_throwaway_capture(self):
        def run(script, *args):
            result = subprocess.run([sys.executable, "-I", "-B", str(HERE / script), *map(str, args)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            signer = "observer_sign.py"
            fixture = "observer_fixture.py"
            help_text = run(signer, "--help")
            for command in ("pubkey", "check", "verify", "targets", "window"):
                self.assertIn(command, help_text)

            run(fixture, "init", root)
            export = root / "export.json"
            run(signer, "pubkey", root / "throwaway.pem", export)
            self.assertEqual(export.read_bytes(), (root / "observer-public.json").read_bytes())
            route = dict(interface_index=1, interface_luid=2, source="192.0.2.2",
                         gateway="192.0.2.1", default_route=True)
            request = dict(run=[1] * 16, boot=[2] * 16, generation=1, nonce=[3] * 16,
                           route=route, topology=[4] * 32, policy=[5] * 32, origin_port=40800,
                           targets=[target()], issued_ms=1, cutoff_ms=10_000, mode="open")
            raw = compact(request)
            (root / "request.json").write_bytes(raw)
            run(signer, "targets", root)
            self.assertEqual(json.loads((root / "targets.json").read_bytes()), request["targets"])
            started = dict(request_sha256=list(hashlib.sha256(raw).digest()), origin_uptime_ms=100,
                           window_start_ms=10, cutoff_ms=request["cutoff_ms"])
            (root / "started.json").write_bytes(compact(started))
            samples = [dict(pc_before_ms=t, observer_ms=t - 90, pc_after_ms=t + 10)
                       for t in range(200, 360, 20)]
            (root / "clock.json").write_bytes(compact(dict(samples=samples)))
            self.assertEqual(json.loads(run(signer, "window", root, 210)),
                             dict(relative_ms=205, uncertainty_ms=22))

            run(fixture, "arm", root)
            run(fixture, "capture", root)
            report = root / "report.json"
            report.write_bytes((root / "out" / "capture.bin").read_bytes()[64:])
            self.assertIn("report verifies", run(signer, "check", root, report))
            self.assertEqual(run(signer, "verify", root, export).splitlines(), ["armed.sig OK", "capture.bin OK"])


@unittest.skipUnless(os.name == "nt", "Windows relay")
class RelayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.mailbox = self.root / "mailbox"
        self.mailbox.mkdir()
        self.gate_root = self.root / "gate"
        self.gate_root.mkdir()

    def relay(self, *args):
        log = self.root / "relay.log"
        proc = subprocess.Popen(["pwsh", "-NoProfile", "-File", str(HERE / "arx-observer-relay.ps1"),
                                 "-Mailbox", str(self.mailbox), "-GateShim", str(HERE / "observer_gate.py"),
                                 "-GateRoot", str(self.gate_root), "-Python", sys.executable,
                                 "-LogFile", str(log), "-StartTimeoutSec", "15", *args],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def finish():
            if proc.poll() is None:
                proc.kill()
            proc.communicate(timeout=5)

        self.addCleanup(finish)

        def ready():
            if proc.poll() is not None:
                raise AssertionError(proc.communicate()[1].decode(errors="replace"))
            return log.exists() and "observer reachable" in log.read_text(encoding="utf-8")

        wait_for(ready)
        publish_noreplace(self.mailbox / "request.json", b'{"run":"synthetic"}')
        return proc

    def gate_run(self):
        runs = self.gate_root / "runs"
        return wait_for(lambda: next((run for run in runs.glob("*") if (run / "request.json").exists()), None))

    def test_exact_frame_exchange_records_eight_samples(self):
        proc = self.relay()
        run = self.gate_run()
        self.assertEqual((run / "request.json").read_bytes(), b'{"run":"synthetic"}')
        publish_noreplace(run / "out" / "armed.sig", b"A" * 64)
        wait_for((self.mailbox / "armed.sig").is_file)
        started = compact(dict(origin_uptime_ms=monotonic_ms(), cutoff_ms=30_000))
        publish_noreplace(self.mailbox / "started.json", started)
        wait_for((run / "clock.json").is_file)
        self.assertEqual((run / "started.json").read_bytes(), started)
        self.assertEqual(len(json.loads((run / "clock.json").read_bytes())["samples"]), 8)
        publish_noreplace(run / "out" / "capture.bin", b"B" * 65)
        _, errors = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, errors.decode(errors="replace"))
        self.assertEqual((self.mailbox / "capture.bin").read_bytes(), b"B" * 65)

    def test_relay_refuses_late_arm(self):
        proc = self.relay("-ArmTimeoutSec", "2")
        _, errors = proc.communicate(timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertRegex(errors, rb"deadline expired|timed out")
        self.assertFalse((self.mailbox / "armed.sig").exists())

    def test_relay_honors_the_native_capture_cutoff(self):
        proc = self.relay()
        run = self.gate_run()
        publish_noreplace(run / "out" / "armed.sig", b"A" * 64)
        wait_for((self.mailbox / "armed.sig").is_file)
        started = compact(dict(origin_uptime_ms=monotonic_ms() - 2_000, cutoff_ms=1_000))
        publish_noreplace(self.mailbox / "started.json", started)
        _, errors = proc.communicate(timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"deadline expired", errors)
        self.assertFalse((run / "started.json").exists())
        self.assertFalse((self.mailbox / "capture.bin").exists())

    def test_relay_does_not_replace_a_reply(self):
        proc = self.relay()
        run = self.gate_run()
        publish_noreplace(self.mailbox / "armed.sig", b"existing")
        publish_noreplace(run / "out" / "armed.sig", b"A" * 64)
        proc.communicate(timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((self.mailbox / "armed.sig").read_bytes(), b"existing")


def _windows_short_path(path):
    """A distinct Windows 8.3 alias, or None when the volume has no short name."""
    if os.name != "nt":
        return None
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetShortPathNameW(os.fspath(path), buffer, len(buffer))
    if length == 0 or length >= len(buffer):
        return None
    short = buffer.value
    canonical = os.path.normcase(os.fspath(Path(path).resolve(strict=True)))
    if os.path.normcase(short) == canonical:
        return None
    return short


class WindowsCryptoDllTests(unittest.TestCase):
    def _plant(self, folder, filename, extras=()):
        dll_dir = Path(folder)
        ssl = dll_dir / "_ssl.pyd"
        ssl.write_bytes(b"x")
        (dll_dir / filename).write_bytes(b"MZ")
        for extra in extras:
            target = dll_dir / extra
            if not target.exists():
                target.write_bytes(b"MZ")
        return ssl

    def test_process_build_selects_its_own_crypto_dll(self):
        # Host CPU tags such as AMD64/ARM64 are not build tags. WoW64 is win32,
        # and x64 Python emulated on ARM64 is win-amd64, so neither loads the
        # ARM64 DLL just because platform.machine() says ARM64.
        cases = (
            ("win-arm64", 8, "libcrypto-3-arm64.dll", ("libcrypto-3.dll", "libcrypto-3-x64.dll", "libcrypto-3-evil.dll")),
            ("Win-ARM64", 8, "libcrypto-3-arm64.dll", ("libcrypto-3.dll",)),
            ("win-amd64", 8, "libcrypto-3.dll", ("libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3-evil.dll")),
            ("WIN-AMD64", 8, "libcrypto-3-x64.dll", ("libcrypto-3-arm64.dll", "libcrypto-3-evil.dll")),
            ("win32", 4, "libcrypto-3.dll", ("libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3-evil.dll")),
        )
        for tag, pointer, filename, extras in cases:
            with self.subTest(tag=tag, filename=filename):
                with tempfile.TemporaryDirectory() as folder:
                    ssl = self._plant(folder, filename, extras)
                    chosen = observer_sign._windows_crypto_path(ssl, tag, pointer)
                    self.assertEqual(chosen.name, filename)
                    self.assertEqual(chosen.parent, Path(folder).resolve(strict=True))
                    self.assertNotEqual(chosen.name, "libcrypto-3-evil.dll")

    def test_missing_and_unknown_dll_names_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            dll_dir = Path(folder)
            ssl = dll_dir / "_ssl.pyd"
            ssl.write_bytes(b"x")
            for name in ("libcrypto-3-evil.dll", "libcrypto-3-arm64.dll.exe", "libcrypto-3.dll.bak"):
                (dll_dir / name).write_bytes(b"MZ")
            (dll_dir / "libcrypto-3-arm64.dll").mkdir()
            for tag, pointer in (("win-arm64", 8), ("win-amd64", 8), ("win32", 4)):
                with self.subTest(tag=tag):
                    with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
                        observer_sign._windows_crypto_path(ssl, tag, pointer)
        with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
            observer_sign._windows_crypto_path("DLLs/_ssl.pyd", "win-arm64", 8)
        with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
            observer_sign._windows_crypto_path("C:\\missing\x00ssl.pyd", "win-amd64", 8)
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder).resolve(strict=True) / "_ssl.pyd"
            with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
                observer_sign._windows_crypto_path(missing, "win-amd64", 8)

    def test_mismatched_process_builds_are_refused(self):
        cases = (
            ("win-amd64", 4), ("win-arm64", 4), ("win32", 8), ("win-arm32", 4),
            ("AMD64", 4), ("AMD64", 8), ("ARM64", 4), ("ARM64", 8), ("x86", 4),
            ("linux-x86_64", 8), ("", 8), (None, 8), ("win-arm64", True), ("win-arm64", 16),
        )
        for tag, pointer in cases:
            with self.subTest(tag=tag, pointer=pointer):
                with self.assertRaisesRegex(Refused, "not a supported OpenSSL 3 build"):
                    observer_sign._windows_crypto_arch(tag, pointer)

    def _load(self, dll_dir, platform_tag, pointer, filename, extras=()):
        ssl = self._plant(dll_dir, filename, extras)
        loaded = {}

        def fake_cdll(path):
            loaded["path"] = path
            return object()

        fake_ssl = types.ModuleType("_ssl")
        fake_ssl.__file__ = str(ssl)
        with (mock.patch.dict(sys.modules, {"_ssl": fake_ssl}),
              mock.patch("sysconfig.get_platform", return_value=platform_tag),
              mock.patch("struct.calcsize", return_value=pointer),
              mock.patch("ctypes.CDLL", side_effect=fake_cdll)):
            observer_sign._windows_crypto()
        return Path(loaded["path"])

    def test_loader_uses_the_canonical_allowlisted_path_beside_ssl(self):
        cases = (
            ("win-arm64", 8, "libcrypto-3-arm64.dll", ("libcrypto-3.dll", "libcrypto-3-x64.dll", "libcrypto-3-evil.dll")),
            ("win-amd64", 8, "libcrypto-3.dll", ("libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3-evil.dll")),
            ("win-amd64", 8, "libcrypto-3-x64.dll", ("libcrypto-3-evil.dll", "libcrypto-3-arm64.dll")),
            ("win32", 4, "libcrypto-3.dll", ("libcrypto-3-x64.dll", "libcrypto-3-arm64.dll", "libcrypto-3-evil.dll")),
        )
        for tag, pointer, filename, extras in cases:
            with self.subTest(tag=tag, filename=filename):
                with tempfile.TemporaryDirectory() as folder:
                    chosen = self._load(Path(folder), tag, pointer, filename, extras)
                    self.assertEqual(chosen.name, filename)
                    self.assertTrue(chosen.is_absolute())
                    self.assertEqual(chosen.parent, Path(folder).resolve(strict=True))
                    self.assertNotEqual(chosen.name, "libcrypto-3-evil.dll")

    def test_unknown_dll_is_not_loaded(self):
        with tempfile.TemporaryDirectory() as folder:
            dll_dir = Path(folder)
            ssl = dll_dir / "_ssl.pyd"
            ssl.write_bytes(b"x")
            (dll_dir / "libcrypto-3-evil.dll").write_bytes(b"MZ")
            called = []
            fake_ssl = types.ModuleType("_ssl")
            fake_ssl.__file__ = str(ssl)
            with (mock.patch.dict(sys.modules, {"_ssl": fake_ssl}),
                  mock.patch("sysconfig.get_platform", return_value="win-arm64"),
                  mock.patch("struct.calcsize", return_value=8),
                  mock.patch("ctypes.CDLL", side_effect=called.append)):
                with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
                    observer_sign._windows_crypto()
            self.assertEqual(called, [])

    def test_noncanonical_dll_directory_resolves_before_the_name_check(self):
        with tempfile.TemporaryDirectory() as folder:
            dll_dir = Path(folder).resolve(strict=True) / "DLLs"
            dll_dir.mkdir()
            (dll_dir / "libcrypto-3-arm64.dll").write_bytes(b"MZ")
            (dll_dir / "libcrypto-3.dll").write_bytes(b"MZ")
            aliased = dll_dir.parent / "DLLs" / ".." / "DLLs"
            self.assertNotEqual(os.path.normcase(str(aliased)), os.path.normcase(str(dll_dir)))
            chosen = observer_sign._allowlisted_crypto_path(aliased, "libcrypto-3-arm64.dll")
            self.assertEqual(chosen, dll_dir / "libcrypto-3-arm64.dll")
            ssl = aliased / "_ssl.pyd"
            ssl.write_bytes(b"x")
            loaded = observer_sign._windows_crypto_path(ssl, "win-arm64", 8)
            self.assertEqual(loaded, dll_dir / "libcrypto-3-arm64.dll")
            short = _windows_short_path(dll_dir)
            if short is not None:
                with self.subTest(short=short):
                    short_ssl = Path(short) / "_ssl.pyd"
                    short_choice = observer_sign._windows_crypto_path(short_ssl, "win-amd64", 8)
                    self.assertEqual(short_choice, dll_dir / "libcrypto-3.dll")

    def test_a_dll_that_resolves_outside_the_ssl_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(strict=True)
            dll_dir = root / "DLLs"
            outside = root / "outside"
            dll_dir.mkdir()
            outside.mkdir()
            planted = dll_dir / "libcrypto-3-arm64.dll"
            planted.write_bytes(b"MZ")
            escaped = outside / "libcrypto-3-arm64.dll"
            escaped.write_bytes(b"MZ")
            real_resolve = Path.resolve

            def redirect(path, *args, **kwargs):
                resolved = real_resolve(path, *args, **kwargs)
                planted_resolved = real_resolve(planted)
                if os.path.normcase(str(resolved)) == os.path.normcase(str(planted_resolved)):
                    return real_resolve(escaped)
                return resolved

            aliased = dll_dir / ".." / "DLLs"
            with mock.patch.object(Path, "resolve", redirect):
                self.assertIsNone(observer_sign._allowlisted_crypto_path(aliased, "libcrypto-3-arm64.dll"))
            ssl = aliased / "_ssl.pyd"
            ssl.write_bytes(b"x")
            with mock.patch.object(Path, "resolve", redirect):
                with self.assertRaisesRegex(Refused, "OpenSSL 3 library"):
                    observer_sign._windows_crypto_path(ssl, "win-arm64", 8)

    def test_reparse_point_on_the_dll_entry_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            dll_dir = Path(folder).resolve(strict=True)
            planted = dll_dir / "libcrypto-3-arm64.dll"
            planted.write_bytes(b"MZ")
            real_lstat = Path.lstat

            def lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if Path(path).name.lower() == planted.name:
                    return type("Stat", (), {
                        "st_mode": stat.S_IFREG,
                        "st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT,
                    })()
                return info

            with mock.patch.object(Path, "lstat", lstat):
                self.assertIsNone(observer_sign._allowlisted_crypto_path(dll_dir, planted.name))
            outside = dll_dir / "outside"
            outside.mkdir()
            target = outside / "libcrypto-3.dll"
            target.write_bytes(b"MZ")
            link = dll_dir / "libcrypto-3.dll"
            try:
                link.symlink_to(target)
            except OSError:
                return
            self.assertIsNone(observer_sign._allowlisted_crypto_path(dll_dir, "libcrypto-3.dll"))

    @unittest.skipUnless(os.name == "nt", "Windows CPython DLL directory")
    def test_this_process_finds_the_shipped_crypto_dll(self):
        import _ssl
        import struct
        import sysconfig

        dll_dir = Path(_ssl.__file__).resolve(strict=True).parent
        platform_tag = sysconfig.get_platform().strip().lower()
        if platform_tag == "win-arm64":
            expected = "libcrypto-3-arm64.dll"
        elif platform_tag == "win32":
            expected = "libcrypto-3.dll"
        elif platform_tag == "win-amd64":
            expected = "libcrypto-3.dll" if (dll_dir / "libcrypto-3.dll").is_file() else "libcrypto-3-x64.dll"
        else:
            self.fail(f"unexpected CPython platform {platform_tag}")
        chosen = observer_sign._windows_crypto_path(_ssl.__file__, platform_tag, struct.calcsize("P"))
        self.assertEqual(chosen.name, expected)
        self.assertTrue(chosen.is_file())
        self.assertEqual(chosen.parent, dll_dir)


if __name__ == "__main__":
    unittest.main()
