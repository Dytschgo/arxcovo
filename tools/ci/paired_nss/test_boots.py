"""python -I -B tools/ci/paired_nss/test_boots.py — no QEMU or live lookups."""

import contextlib
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, call, mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import boots
sys.path.pop(0)


# Independently spell out the synthetic Rust wire fixture and guest records.
BINDING = (
    b'{"schema":"arxd-service/1","client":{"identity":"1061"},'
    b'"owner":{"identity":"1061","linux_account":{"login":"fixture","primary_gid":1072}},'
    b'"rights":"standard","workspace":"/work/arxcovo","environment":{},'
    b'"limits":{"max_concurrent_runs":1,"memory_bytes":8589934592,"pids":512},'
    b'"agents":[{"principal":"proof","token_sha256":"' + b'a' * 64 + b'"}],'
    b'"granted_batch_right":false}'
)
PIN = hashlib.sha256(BINDING).digest()
SIZE = len(BINDING).to_bytes(4, "big")
A, B = b"a" * 32, b"b" * 32
READY = b"ARXNSS1 READY\n"
CONTROL = (
    b"A Bind=OK Revalidate=OK Preflight=OK "
    b"local=base candidate=base service=base observer=base custody=OK finish=OK\n"
)
CHANGED = (
    b"B Bind=Identity@Compare.Disagreement Preflight=PreflightFailed@Compare.Disagreement "
    b"local=base candidate=base service=alternate observer=alternate custody=OK finish=OK\n"
)
FIRST = READY + A + CONTROL + SIZE + BINDING
SECOND = READY + B + CHANGED + hashlib.sha256(B + BINDING).digest()


class Stream(io.BytesIO):
    """Partial reads, no real sockets on any platform."""

    def __init__(self, data=b""):
        super().__init__(data)
        self.sent = []
        self.timeouts = []

    def fileno(self):
        return 20

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, n):
        return self.read(min(n, 7))

    def settimeout(self, seconds):
        self.timeouts.append(seconds)


class Protocol(unittest.TestCase):
    def exchange(self, wire, prior=None):
        with patch.object(boots.os, "urandom", return_value=A if prior is None else B):
            return boots._exchange(Stream(wire), prior, time.monotonic_ns() + 10**9)

    def test_corrupt_control_or_unbounded_length_never_yields_prior(self):
        for wire in (
            b"", FIRST[:-1], FIRST + b"\0", FIRST.replace(A, B, 1),
            FIRST.replace(CONTROL, CONTROL.replace(b" Revalidate=OK", b"")),
            FIRST.replace(SIZE, bytes(4)), FIRST.replace(SIZE, b"\xff" * 4),
            FIRST.replace(b'"standard"', b'"Standard"'),
        ):
            with self.assertRaises(boots.BootError):
                self.exchange(wire)

    def test_b_requires_both_comparison_stops_provider_change_and_receipt(self):
        prior = self.exchange(FIRST)
        for wire in (
            SECOND.replace(b"Identity@Compare.Disagreement", b"Identity@Parse"),
            SECOND.replace(b"PreflightFailed@Compare.Disagreement", b"PreflightFailed@Peer"),
            SECOND.replace(b"observer=alternate", b"observer=base"),
            SECOND.replace(b"custody=OK", b"custody=NO"),
            SECOND.replace(B, A, 1), SECOND[:-32] + PIN, SECOND[:-1], SECOND + b"x",
        ):
            with self.assertRaises(boots.BootError):
                self.exchange(wire, prior)

    def test_prior_rechecked_before_sending(self):
        for prior in (boots._Binding(BINDING, bytes(32)), boots._Binding(BINDING + b" ", PIN)):
            stream = Stream(SECOND)
            with self.assertRaises(boots.BootError):
                boots._exchange(stream, prior, time.monotonic_ns() + 10**9)
            self.assertFalse(stream.sent)


class Admission(unittest.TestCase):
    def test_root_mismatched_ids_capabilities_and_missing_evidence_refused(self):
        status = b"CapInh: 0\nCapPrm: 0\nCapEff: 0\nCapAmb: 0\n"
        with patch.object(boots, "os") as system, patch.object(boots.sys, "platform", "linux"):
            system.uname.return_value.machine = "x86_64"
            system.getresgid.return_value = (42,) * 3
            system.getgroups.return_value = [42]
            normal = (42,) * 3
            system.getresuid.return_value = normal
            with patch("builtins.open", mock_open(read_data=status)):
                boots._host()
            for ids, data in (
                ((0,) * 3, status), ((42, 43, 42), status),
                (normal, status.replace(b"CapEff: 0", b"CapEff: 1")), (normal, b""),
            ):
                system.getresuid.return_value = ids
                with patch("builtins.open", mock_open(read_data=data)):
                    with self.assertRaises((boots.BootError, KeyError)):
                        boots._host()


class Pair(unittest.TestCase):
    def setUp(self):
        def stub(module, name, **kw):
            return self.enterContext(patch.object(module, name, create=True, **kw))

        self.now = 700 * 10**9
        self.start = 1 * 10**9
        self.end = self.start + boots.BUDGET_NS
        self.clock = stub(boots.time, "monotonic_ns", return_value=self.now)
        stub(boots, "_host")
        stub(boots, "_runtime")
        self.verify = stub(boots, "_verify")
        stub(boots.os, "urandom", side_effect=[A, B])
        self.kill = stub(boots.os, "killpg")
        stub(boots.signal, "SIGKILL", new=9)
        self.launch = stub(boots.subprocess, "Popen")
        self.sockets = [(Stream(FIRST), Stream()), (Stream(SECOND), Stream())]
        stub(boots, "socket").socketpair.side_effect = self.sockets
        self.procs = [Mock(pid=500 + i, returncode=None) for i in range(2)]
        for proc in self.procs:
            def wait(timeout, child=proc):
                child.returncode = 0
                return child.returncode
            proc.wait.side_effect = wait
        self.launch.side_effect = self.procs
        self.blobs = [boots.Blob(i, 4096, bytes([i]) * 32) for i in range(10, 15)]
        self.runtime = Mock(return_value=None)
        self.inputs = boots.Inputs(*self.blobs, Path("/private/job"), self.runtime)
        self.admit()

    def admit(self):
        token = boots._active.set((self.inputs, self.start, self.end))
        self.addCleanup(boots._active.reset, token)

    def test_substitute_or_reset_clock_never_reaches_launch(self):
        with patch.object(self, "inputs", replace(self.inputs)):
            self.assertRaisesRegex(boots.BootError, "unstaged", self.run_job)
        self.start += 1
        self.assertRaisesRegex(boots.BootError, "unstaged", self.run_job)
        self.launch.assert_not_called()
        self.runtime.assert_not_called()

    def run_job(self):
        return boots.run_pair(self.inputs, started_ns=self.start, deadline_ns=self.end)

    def test_only_selected_disks_and_exact_prior_cross_the_boundary(self):
        report = self.run_job()
        for text in ("fixture", "1061", PIN.hex(), "1072"):
            self.assertNotIn(text, str(report))
        self.assertEqual(report["A"]["record"], CONTROL.decode().strip())
        self.assertEqual(report["B"]["record"], CHANGED.decode().strip())
        self.assertEqual(self.runtime.call_count, 2)
        self.assertEqual(self.verify.call_args_list, [
            call(blob, self.end - boots.REAP_NS, disk=i >= 2)
            for i, blob in enumerate(self.blobs)
        ] * 2)
        self.assertEqual(self.sockets[0][0].sent, [b"A" + A, b"ARXNSS1 ACK\n"])
        self.assertEqual(self.sockets[1][0].sent,
                         [b"B" + B + PIN + SIZE + BINDING, b"ARXNSS1 ACK\n"])
        for i, launch in enumerate(self.launch.call_args_list):
            args, opts = launch.args[0], launch.kwargs
            self.assertEqual(opts["pass_fds"], (10, 11, 12, 13 + i, 20))
            self.assertTrue(opts["start_new_session"] and opts["close_fds"])
            self.assertEqual(set(opts["env"]), {"LC_ALL", "HOME", "QEMU_MODULE_DIR"})
            for fd in ("stdin", "stdout", "stderr"):
                self.assertEqual(opts[fd], subprocess.DEVNULL)
            for flag, value in (("-accel", "tcg,thread=single"), ("-nic", "none"),
                                ("-kernel", "/proc/self/fd/10"), ("-initrd", "/proc/self/fd/11")):
                self.assertEqual(args[args.index(flag) + 1], value)
            self.assertIn(f"fd={13 + i},set=2", args)
            self.assertIn("fd=12,set=1", args)
            self.assertEqual(sum("format=raw,readonly=on" in str(arg) for arg in args), 2)
            self.assertTrue(all(s.closed for s in self.sockets[i]))
        self.kill.assert_not_called()

    def test_adapter_uses_original_clock_and_releases_inputs_before_success(self):
        released = []

        @contextlib.contextmanager
        def verified(start, end):
            self.assertEqual((start, end), (self.start, self.end))
            try:
                yield self.inputs
            finally:
                released.append(True)

        out = io.StringIO()
        with (
            patch.object(os, "environ", {"ARX_HOSTED_START_NS": str(self.start)}),
            patch.object(boots, "_stage", return_value=verified),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(boots.main(), 0)
        self.assertEqual(released, [True])
        self.assertEqual(set(json.loads(out.getvalue())), {"A", "B"})
        self.assertNotIn("fixture", out.getvalue())

    def test_bad_exit_after_valid_a_never_starts_b(self):
        self.procs[0].returncode = 1
        self.procs[0].wait.side_effect = [1]
        with self.assertRaisesRegex(boots.BootError, "A transport exit"):
            self.run_job()
        self.assertEqual(self.launch.call_count, 1)
        self.assertTrue(all(s.closed for s in self.sockets[0]))

    def test_transport_loss_reaps_child_and_suppresses_private_diagnostics(self):
        self.sockets[1][0].sendall = Mock(side_effect=BrokenPipeError("fixture"))
        with self.assertRaisesRegex(boots.BootError, "^B transport unavailable$") as caught:
            self.run_job()
        self.assertIsNone(caught.exception.__context__)
        self.kill.assert_called_once_with(501, 9)
        self.procs[1].wait.assert_called_once()
        self.assertTrue(all(s.closed for s in self.sockets[1]))

    def test_timeout_after_transfer_uses_remaining_job_budget_and_reaps(self):
        self.procs[0].wait.side_effect = [subprocess.TimeoutExpired("private", 79), -9]
        with self.assertRaisesRegex(boots.BootError, "A transport deadline"):
            self.run_job()
        self.assertEqual(self.procs[0].wait.call_args_list, [call(timeout=79), call(timeout=81)])
        self.kill.assert_called_once_with(500, 9)
        self.assertTrue(all(s.closed for s in self.sockets[0]))
        self.assertEqual(self.launch.call_count, 1)

    def test_slow_peer_cannot_reset_deadline_per_fragment(self):
        stream = self.sockets[0][0]
        def receive(n):
            self.clock.return_value += 40 * 10**9
            return stream.read(min(n, 7))
        stream.recv = receive
        with self.assertRaisesRegex(boots.BootError, "A transport deadline"):
            self.run_job()
        self.assertEqual(stream.timeouts, [79, 39])
        self.kill.assert_called_once_with(500, 9)
        self.procs[0].wait.assert_called_once_with(timeout=1)

    def test_staging_time_and_budget_are_mandatory(self):
        for self.end in (self.end + 1, self.now + boots.REAP_NS, self.now - 1):
            with self.assertRaises(boots.BootError):
                self.run_job()
        self.launch.assert_not_called()

    def test_second_verification_failure_blocks_b(self):
        self.runtime.side_effect = [None, ValueError("private")]
        with self.assertRaisesRegex(boots.BootError, "^B inputs runtime$"):
            self.run_job()
        self.assertEqual(self.launch.call_count, 1)

    def test_same_source_is_not_a_pair(self):
        self.inputs = replace(self.inputs, changed=replace(self.inputs.control, fd=15))
        self.admit()
        with self.assertRaisesRegex(boots.BootError, "duplicate input"):
            self.run_job()
        self.launch.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "Linux memfd seals")
class SealedInputs(unittest.TestCase):
    def test_seals_access_mode_and_hash_independently_required(self):
        import fcntl
        data = bytearray(4096)
        data[1080:1082] = b"\x53\xef"
        writer = os.memfd_create("test", os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, writer)
        os.write(writer, data)
        reader = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY)
        self.addCleanup(os.close, reader)
        blob = boots.Blob(reader, len(data), hashlib.sha256(data).digest())
        deadline = time.monotonic_ns() + 5 * 10**9
        with self.assertRaisesRegex(boots.BootError, "seals"):
            boots._verify(blob, deadline, disk=True)
        fcntl.fcntl(writer, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_WRITE)
        boots._verify(blob, deadline, disk=True)
        with self.assertRaisesRegex(boots.BootError, "seals"):
            boots._verify(replace(blob, fd=writer), deadline, disk=True)
        with self.assertRaisesRegex(boots.BootError, "digest"):
            boots._verify(replace(blob, sha256=bytes(32)), deadline, disk=True)


if __name__ == "__main__":
    unittest.main()
