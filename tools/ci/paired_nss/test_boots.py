"""python -I -B tools/ci/paired_nss/test_boots.py — no QEMU or live lookups."""
# Measurement-only branch for the 2026-12-24 freeze. Never merge.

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
import guest_units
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

    def __init__(self, data=b"", fd=20):
        super().__init__(data)
        self.fd = fd
        self.sent = []
        self.blocking = True

    def fileno(self):
        return self.fd

    def send(self, data):
        self.sent.append(bytes(data))
        return len(data)

    def recv(self, n):
        return self.read(min(n, 7))

    def setblocking(self, blocking):
        self.blocking = blocking


class Pipe(Stream):
    """A nonblocking serial pipe: None (EAGAIN) while open and empty, b"" once closed."""

    def __init__(self, data=b"", fd=30, *, open=True):
        super().__init__(data, fd)
        self.open = open
        self.reads = []
        self.taken = 0

    def read(self, n=-1):
        self.reads.append(n)
        chunk = super().read(n)
        self.taken += len(chunk)
        return chunk if chunk or not self.open else None

    def exit(self, data):
        """The child writes its last burst, then its end of the pipe closes."""
        position = self.tell()
        self.seek(0, io.SEEK_END)
        self.write(data)
        self.seek(position)
        self.open = False


# Over 4 KiB of benign lines below the per-line cap, then a private-text marker.
BURST = (b"y" * 1000 + b"\n") * 20 + b"Kernel panic - not syncing: private\n"


def ready(read, write, errors, timeout):
    return read, write, []


def assert_serial_controller_order(case, argv):
    """The sole virtio-serial controller precedes every port on argv and in PCI slots."""
    devices = [str(argv[i + 1]) for i, arg in enumerate(argv) if arg == "-device"]
    controllers = [i for i, d in enumerate(devices) if d.startswith("virtio-serial-pci,")]
    ports = [i for i, d in enumerate(devices) if d.startswith("virtserialport,")]
    case.assertEqual(len(controllers), 1, "exactly one virtio-serial-pci controller")
    case.assertTrue(ports, "at least one virtserialport")
    case.assertLess(controllers[0], min(ports), "virtserialport precedes its controller")

    def slot(device):
        addrs = [opt[5:] for opt in device.split(",") if opt.startswith("addr=")]
        case.assertEqual(len(addrs), 1, f"one PCI addr in {device}")
        return int(addrs[0], 16)

    disks = [slot(d) for d in devices if d.startswith("virtio-blk-pci,")]
    case.assertTrue(disks, "at least one virtio-blk-pci disk")
    case.assertLess(slot(devices[controllers[0]]), min(disks),
                    "controller PCI slot must be below every disk")


class DeadlineExchange(unittest.TestCase):
    def test_rust_caller_transfers_the_binding_under_one_deadline(self):
        end = time.monotonic_ns() + 5_000_000_000
        prior = None
        for wire, nonce, request in (
            (FIRST, A, b"A" + A),
            (SECOND, B, b"B" + B + PIN + SIZE + BINDING),
        ):
            host, peer = boots.socket.socketpair()
            with host, peer:
                peer.settimeout(2)
                peer.sendall(wire)
                peer.shutdown(boots.socket.SHUT_WR)
                with patch.object(boots.os, "urandom", return_value=nonce):
                    prior = boots._exchange(host, prior, end)
                self.assertFalse(host.getblocking())
                self.assertEqual(prior.pin, PIN)
                host.close()
                with peer.makefile("rb") as response:
                    self.assertEqual(response.read(), request + boots.ACK)

    def test_expired_rust_deadline_stops_before_challenge(self):
        host, peer = boots.socket.socketpair()
        with host, peer:
            peer.sendall(READY)
            with self.assertRaises(TimeoutError):
                boots._exchange(host, None, time.monotonic_ns())
            peer.setblocking(False)
            with self.assertRaises(BlockingIOError):
                peer.recv(1)


class Protocol(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(boots.select, "select", side_effect=ready))
        self.transport = boots._Transport(time.monotonic_ns() + 10**9)

    def exchange(self, wire, prior=None):
        with patch.object(boots.os, "urandom", return_value=A if prior is None else B):
            return boots._exchange_with_transport(Stream(wire), prior, self.transport)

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
                boots._exchange_with_transport(stream, prior, self.transport)
            self.assertFalse(stream.sent)

    def test_short_nonblocking_writes_preserve_the_exact_request_and_ack(self):
        stream = Stream(FIRST)
        written = bytearray()

        def send(data):
            written.extend(data[:3])
            return min(3, len(data))

        stream.send = send
        with patch.object(boots.os, "urandom", return_value=A):
            self.assertEqual(boots._exchange_with_transport(stream, None, self.transport).pin, PIN)
        self.assertEqual(written, b"A" + A + boots.ACK)

    def test_refusal_identifies_exact_wire_step(self):
        prior = boots._Binding(BINDING, PIN)
        for wire, binding, step in (
            (b"x" + FIRST[1:], None, "READY"), (READY + B, None, "challenge-echo"),
            (READY + A + b"x", None, "decision"), (READY + A + CONTROL, None, "binding-size"),
            (FIRST[:-1], None, "binding"), (SECOND[:-1], prior, "receipt"),
            (SECOND + b"x", prior, "EOF"),
        ):
            with self.subTest(step=step), self.assertRaises(boots.BootError):
                self.exchange(wire, binding)
            self.assertEqual(self.transport.step, step)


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


class Console(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "select on Linux pipes and Unix sockets")
    def test_real_pipe_is_drained_but_cannot_supply_missing_proof_bytes(self):
        transport = boots._Transport(time.monotonic_ns() + 10**9)
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb", buffering=0) as pipe, os.fdopen(writer, "wb", buffering=0) as sink:
            os.set_blocking(reader, False)
            transport.pipe = pipe
            host, peer = boots.socket.socketpair(boots.socket.AF_UNIX, boots.socket.SOCK_STREAM)
            with host, peer:
                host.setblocking(False)
                sink.write(FIRST + b"\nKernel panic\n")
                peer.sendall(READY[:1])
                peer.close()
                with self.assertRaisesRegex(boots.BootError, "truncated"):
                    boots._exchange_with_transport(host, None, transport)
                self.assertEqual(transport.step, "READY")
                self.assertEqual(transport.console.events, {"serial", "panic"})

    def test_complete_lines_only_across_chunks_and_no_suffix_of_overlong_line(self):
        console = boots._Console()
        console.feed(b"\xffLinux ver")
        console.feed(b"sion private\r\nsystemd[1]: Failed to start arx-can")
        self.assertEqual(console.events, {"serial", "kernel"})
        console.feed(b"didate.service\r\n" + b"x" * console.LINE)
        console.feed(b"Kernel panic\nStopped arx-lookup.service\nKernel panic")
        self.assertEqual(console.events, {"serial", "kernel", "systemd", "candidate-failed",
                                          "long-line", "lookup-stopped"})
        self.assertLessEqual(len(console.partial), console.LINE)

    def test_manager_mounts_port_dependencies_and_unprivileged_role_failures(self):
        console = boots._Console()
        console.feed(
            b"Run /init as init process\nEXT4-fs (vda): mounted filesystem private\n"
            b"EXT4-fs (vdb): mounted filesystem private\nsystemd[1]: running in system mode\n"
            b"Failed to enqueue default.target: Unit dbus.service not found.\n"
            b"Dependency failed for systemd-userdbd.service\nListening on arx-candidate.socket.\n"
            b"Started arx-observer.service.\narx-observer.service: Main process exited, status=217/USER\n"
            b"arx-lookup.service: Failed at step EXEC spawning private\n"
            b"Starting arx-candidate.service\narx-candidate.service: Failed with result 'exit-code'.\n"
            b"arx-candidate.service: Deactivated successfully.\nKernel panic - private\n"
            b"Out of memory: Killed process private\n"
        )
        self.assertTrue({"initrd", "base-mounted", "source-mounted", "systemd", "manager-failed",
                         "unit-missing", "bus-missing", "dependency-failed", "userdb-failed",
                         "port-started", "observer-started", "observer-credentials", "observer-failed",
                         "lookup-exec", "lookup-failed", "candidate-starting", "candidate-failed",
                         "candidate-stopped", "panic", "out-of-memory"} <= console.events)

    def test_candidate_status_is_only_a_fixed_hint_during_ready(self):
        prefix = b"systemd[1]: arx-candidate.service: Main process exited, code=exited, status="
        for status, gate, clock in (
            (b"4/NOPERMISSION", "entry", "refused-0-5s"),
            (b"29/n/a", "mounts", "refused-5-30s"),
            (b"54/n/a", "packages", "refused-30-60s"),
            (b"67/NOUSER", "candidate-hash", "refused-60-150s"),
            (b"74/IOERR", "gnu-hash", "expired-150s-plus"),
            (b"99/n/a", "port", "unknown"),
        ):
            console = boots._Console()
            console.feed(b"private " + prefix + status[:1])
            console.feed(status[1:] + b"\r\n")
            error = boots.BootError("A transport deadline", step="READY", events=console.events)
            self.assertEqual(str(error), "A transport deadline step=READY console=serial,systemd,"
                             f"candidate-failed candidate_gate={gate} guest_clock={clock}")
            error.step = "challenge-echo"
            self.assertNotIn("candidate_gate", str(error))
            error.step = "READY"
            console.feed(prefix + b"10/n/a\n")
            self.assertNotIn("candidate_gate", str(error))

    def test_candidate_exit_survives_split_console_line_endings(self):
        line = b"arx-candidate.service: Main process exited, code=exited, status=68/NOHOST"
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            with self.subTest(ending=ending):
                console = boots._Console()
                console.feed(line)
                for byte in ending[:-1]:
                    console.feed(bytes([byte]))
                self.assertFalse(console.events.intersection(boots._FAILURES))
                console.feed(b"\n")
                error = boots.BootError("A transport deadline", step="READY", events=console.events)
                self.assertEqual(str(error), "A transport deadline step=READY console=serial,candidate-failed "
                                 "candidate_gate=candidate-hash guest_clock=expired-150s-plus")

    def test_unrelated_exits_and_malformed_status_cannot_supply_candidate_gate(self):
        prefix = b"arx-candidate.service: Main process exited, code=exited, status="
        for line in (prefix.replace(b"candidate", b"observer") + b"64/USAGE",
                     prefix.replace(b"candidate", b"lookup") + b"64/USAGE",
                     prefix.replace(b"code=exited", b"code=killed") + b"9/KILL",
                     b"other-" + prefix + b"64/USAGE",
                     *(prefix + value for value in (b"0/SUCCESS", b"1/FAILURE", b"3/n/a", b"101/n/a",
                                                    b"217/USER", b"012/n/a", b"50", b"50/n/a private",
                                                    b"68/NOHOST\r\r\r", b"68/NOHOST\r\rprivate"))):
            console = boots._Console()
            console.feed(line + b"\n")
            self.assertFalse(console.events.intersection(boots._FAILURES))

    def test_each_guest_ordinal_has_the_matching_fixed_host_label(self):
        # The Rust regression pins the order and starting offset separately.
        source = Path(__file__).resolve().parents[3] / "crates/arxd/src/service/owner_agreement/guest_diagnostic.rs"
        variants = source.read_text(encoding="utf-8").split("enum Stage {", 1)[1].split("}", 1)[0]
        names = [name.strip() for name in variants.split(",") if name.strip()]
        expected = [name.title().replace("-", "") for name in boots._STAGES]
        self.assertEqual(names, expected)
        self.assertEqual(set.union(*boots._ROLE_STAGES.values()), set(range(102, 126)))

    def test_lookup_discovery_status_order_identity_and_auth_progress(self):
        root = Path(__file__).resolve().parents[3] / "crates/arxd/src/service/owner_agreement"
        source = (root / "guest_manager_trace.rs").read_text(encoding="utf-8")
        variants = source.split("enum Step {", 1)[1].split("}", 1)[0]
        self.assertEqual([item.strip() for item in variants.split(",") if item.strip()],
                         [step.title().replace("-", "") for step in boots._BUS_STEPS])
        self.assertIn('const PATH: &str = "/run/dbus/system_bus_socket";',
                      (root / "guest_manager_bus.rs").read_text(encoding="utf-8"))
        for code in range(128, 200):
            console = boots._Console()
            line = f"private arx-lookup.service: Main process exited, code=exited, status={code}/n/a\r\r\n"
            console.feed(line[:-5].encode())
            console.feed(line[-5:].encode())
            message = str(boots.BootError("A transport deadline", step="challenge-echo", events=console.events))
            index, offset = divmod(code - 128, 4)
            auth = ("not-started" if code < 148 else "send-unconfirmed" if code < 152 else
                    "sent-unconfirmed" if code < 156 else "accepted")
            error = ("none", "access", "unavailable", "other")[offset]
            self.assertIn(f"lookup_gate=bus-discovery lookup_step={boots._BUS_STEPS[index]} "
                          f"lookup_errno={error} lookup_auth={auth} lookup_uid_gid=fixed "
                          "lookup_path=/run/dbus/system_bus_socket", message)
            self.assertNotIn("private", message)
            self.assertNotIn(str(code), message)

    def test_discovery_is_lookup_only_and_conflicting_or_abnormal_exits_give_no_detail(self):
        console = boots._Console()
        for role, code in (("observer", 128), ("candidate", 199), ("lookup", 127), ("lookup", 200),
                           ("lookup", 101), ("lookup", 82), ("lookup", 94), ("candidate", 100)):
            console.feed(f"arx-{role}.service: Main process exited, code=exited, status={code}/n/a\n".encode())
        console.feed(b"arx-lookup.service: Main process exited, code=killed, status=152/KILL\n")
        console.feed(b"arx-lookup.service: Main process exited, code=exited, status=152/n/a private\n")
        error = boots.BootError("A transport deadline", step="READY", events=console.events)
        self.assertNotIn("_gate=", str(error))
        for code in (152, 184):
            console.feed(f"arx-lookup.service: Main process exited, code=exited, status={code}/n/a\n".encode())
        self.assertNotIn("lookup_step", str(error))
        for code, identity in ((4, "other"), (100, "dynamic-range"), (10, "fixed"), (124, "fixed")):
            console = boots._Console()
            console.feed(f"arx-lookup.service: Main process exited, code=exited, status={code}/n/a\n".encode())
            message = str(boots.BootError("A transport deadline", step="READY", events=console.events))
            self.assertIn(f"lookup_uid_gid={identity}", message)
            self.assertNotIn("lookup_step", message)

    def test_observer_entry_point_never_sets_the_manager_or_port_gate(self):
        source = (Path(__file__).resolve().parents[3]
                  / "crates/arxd/src/service/owner_agreement/guest_live.rs").read_text(encoding="utf-8")
        body = source.split("fn observer() -> Checked<()> {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("gate.set(Gate::BusDiscovery);", body)
        self.assertIn("Enrollment::read(until, gate)", body)
        # run() is the only caller that sets Manager or Port.
        for absent in ("Gate::Manager", "Gate::Port", "run("):
            self.assertNotIn(absent, body)

    def test_observer_hints_drop_unreachable_manager_and_port_gates_only(self):
        hints = boots._ROLE_HINTS["observer"]
        unreachable = range(88, 100)
        for code in unreachable:
            self.assertNotIn(code, hints)
        self.assertFalse(any("_gate=manager" in hint or "_gate=port" in hint for hint in hints.values()))
        clocks = ("refused-0-5s", "refused-5-30s", "refused-30-60s", "refused-60-150s",
                  "expired-150s-plus", "unknown")
        reachable = [gate for gate in boots._GATES if gate not in ("manager", "port")]
        self.assertEqual(reachable[-1], "bus-discovery")
        for i, gate in enumerate(reachable):
            for j, clock in enumerate(clocks):
                self.assertEqual(hints[4 + 6 * i + j], f"observer_gate={gate} observer_clock={clock}")
        stages = {108: "monitor", 118: "observer-listen", 119: "observer-control",
                  120: "observer-peer", 121: "observer-witness", 122: "observer-finish", 101: "panic"}
        for code, stage in stages.items():
            self.assertEqual(hints[code], f"observer_stage={stage}")
        signals = {f"signal-{name}" for name in ("kill", "term", "abrt", "other")}
        for key in signals:
            self.assertEqual(hints[key], f"observer_{key.replace('-', '=', 1)}")
        self.assertEqual(set(hints), set(range(4, 88)) | set(stages) | signals)

    def test_observer_manager_or_port_exit_gives_no_hint_but_still_counts_as_failed(self):
        for code in range(88, 100):
            with self.subTest(code=code):
                console = boots._Console()
                console.feed(f"arx-observer.service: Main process exited, code=exited, "
                             f"status={code}/n/a\r\r\n".encode())
                self.assertEqual(console.events, {"serial", "observer-failed"})
                message = str(boots.BootError("A transport deadline", step="challenge-echo",
                                              events=console.events))
                self.assertEqual(message, "A transport deadline step=challenge-echo "
                                 "console=serial,observer-failed")
        # A reachable observer gate still gets its fixed label beside an
        # unreachable exit, and the candidate and lookup still name both gates.
        console = boots._Console()
        for role, code in (("observer", 93), ("observer", 87), ("candidate", 88), ("lookup", 93)):
            console.feed(f"arx-{role}.service: Main process exited, code=exited, status={code}/n/a\n".encode())
        message = str(boots.BootError("A transport deadline", step="READY", events=console.events))
        self.assertIn(" candidate_gate=manager guest_clock=refused-0-5s lookup_gate=manager "
                      "lookup_clock=unknown lookup_uid_gid=fixed", message)
        self.assertTrue(message.endswith(" observer_gate=bus-discovery observer_clock=unknown"), message)

    def test_candidate_and_lookup_gate_hints_are_unchanged(self):
        candidate, lookup = boots._ROLE_HINTS["candidate"], boots._ROLE_HINTS["lookup"]
        for code, gate in ((82, "bus-discovery"), (88, "manager"), (94, "port")):
            self.assertEqual(candidate[code], f"candidate_gate={gate} guest_clock=refused-0-5s")
        self.assertLessEqual(set(range(4, 100)), set(candidate))
        self.assertEqual(lookup[88], "lookup_gate=manager lookup_clock=refused-0-5s lookup_uid_gid=fixed")
        self.assertEqual(lookup[93], "lookup_gate=manager lookup_clock=unknown lookup_uid_gid=fixed")
        for code in (*range(82, 88), *range(94, 100)):
            self.assertNotIn(code, lookup)
        self.assertEqual(lookup[100], "lookup_gate=entry lookup_uid_gid=dynamic-range")
        self.assertLessEqual(set(range(128, 200)), set(lookup))

    def test_post_ready_exit_states_are_role_specific_and_do_not_infer_receipt(self):
        prefix = b"arx-candidate.service: Main process exited, code=exited, status="
        for code, stage, receipt in (
            (102, "challenge-read", False), (103, "challenge-received", True),
            (104, "wait-monitor", True), (105, "wait-witness", True),
            (106, "wait-lookup", True), (108, "monitor", True), (109, "peer", True),
            (110, "bind", True), (111, "revalidate", True), (112, "preflight", True),
            (113, "witness", True), (114, "finish", True), (115, "binding-check", True),
            (116, "response", True), (117, "ack", True), (125, "exchange", False),
        ):
            with self.subTest(code=code):
                console = boots._Console()
                for byte in prefix + str(code).encode() + b"/n/a\r\r\n":
                    console.feed(bytes([byte]))
                message = boots.BootError("A transport deadline", step="challenge-echo", events=console.events)
                self.assertIn(f"candidate_stage={stage}", str(message))
                self.assertEqual("candidate_challenge=received" in str(message), receipt)

    def test_peer_stage_conflicts_are_suppressed_independently(self):
        console = boots._Console()
        def feed(role, status):
            console.feed(f"arx-{role}.service: Main process exited, code=exited, status={status}/n/a\n".encode())
        feed("observer", 120)
        feed("lookup", 124)
        feed("lookup", 124)
        feed("candidate", 110)
        message = boots.BootError("A transport deadline", step="challenge-echo", events=console.events)
        self.assertIn("candidate_stage=bind candidate_challenge=received lookup_stage=service-accept "
                      "lookup_uid_gid=fixed observer_stage=observer-peer", str(message))
        feed("lookup", 123)
        self.assertNotIn("lookup_stage", str(message))
        self.assertIn("observer_stage=observer-peer", str(message))
        feed("candidate", 102)
        self.assertNotIn("candidate_challenge", str(message))
        self.assertNotIn("candidate_stage", str(message))

    def test_setup_exits_foreign_units_and_invalid_ordinals_have_no_receipt(self):
        console = boots._Console()
        for role, status in (("candidate", 107), ("candidate", 120),
                             ("candidate", 126), ("candidate", 217), ("lookup", 102),
                             ("observer", 111), ("candidate", "0103"), ("other", 103)):
            console.feed(f"arx-{role}.service: Main process exited, code=exited, status={status}/n/a\n".encode())
        console.feed(b"arx-candidate.service: Main process exited, code=exited, status=103/n/a private\n")
        console.feed(b"arx-candidate.service: Main process exited, code=killed, status=9/KILL private\n")
        message = str(boots.BootError("A transport deadline", step="challenge-echo", events=console.events))
        for field in ("_stage=", "_gate=", "_signal=", "candidate_challenge", "private"):
            self.assertNotIn(field, message)

    def test_killed_and_panicked_mains_map_to_fixed_labels_for_every_role(self):
        cases = ((b"code=killed, status=9/KILL", "signal=kill"),
                 (b"code=killed, status=15/TERM", "signal=term"),
                 (b"code=killed, status=6/ABRT", "signal=abrt"),
                 (b"code=killed, status=11/SEGV", "signal=other"),
                 (b"code=killed, status=1/HUP", "signal=other"),
                 (b"code=killed, status=64/n/a", "signal=other"),
                 (b"code=exited, status=101/n/a", "stage=panic"))
        for role in ("candidate", "lookup", "observer"):
            for status, label in cases:
                for step in ("READY", "challenge-echo", "EOF"):
                    with self.subTest(role=role, status=status, step=step):
                        console = boots._Console()
                        line = (b"[  42.1] systemd[1]: arx-" + role.encode() + b".service: Main process exited, "
                                + status + b"\r\r\n")
                        console.feed(line[:-9])
                        console.feed(line[-9:])
                        self.assertFalse(console.events.intersection(boots._FAILURES))
                        message = str(boots.BootError("A transport deadline", step=step,
                                                      events=console.events))
                        self.assertTrue(message.endswith(f" {role}_{label}"), message)
                        # No claim about receipt, identity, gate or another role.
                        for field in ("_challenge", "_uid_gid", "_gate=", "_clock", "_step"):
                            self.assertNotIn(field, message)
                        for other in {"candidate", "lookup", "observer"} - {role}:
                            self.assertNotIn(other + "_", message)
                        # No raw guest text or numbers escape the parser.
                        for raw in ("42", "101", "KILL", "TERM", "ABRT", "SEGV", "HUP", "systemd["):
                            self.assertNotIn(raw, message)
                        for digit in "0123456789":
                            self.assertNotIn(digit, message.split(" step=", 1)[1])

    def test_invalid_killed_lines_and_conflicting_terminal_states_give_no_signal(self):
        prefix = b"arx-observer.service: Main process exited, "
        for line in (prefix + b"code=killed, status=65/n/a",
                     prefix + b"code=killed, status=0/n/a",
                     prefix + b"code=killed, status=09/KILL",
                     prefix + b"code=killed, status=9",
                     prefix + b"code=killed, status=9/kill",
                     prefix + b"code=killed, status=9/KILL private",
                     prefix + b"code=dumped, status=6/ABRT",
                     b"other-" + prefix + b"code=killed, status=9/KILL",
                     prefix.replace(b"observer", b"other") + b"code=killed, status=9/KILL"):
            with self.subTest(line=line):
                console = boots._Console()
                console.feed(line + b"\n")
                message = str(boots.BootError("A transport deadline", step="EOF", events=console.events))
                for field in ("_signal=", "_stage=", "private"):
                    self.assertNotIn(field, message)
        # One terminal observation per role: a signal plus an exit, two
        # signals, or a panic plus a stage leave that role without a hint.
        for first, second in ((b"code=killed, status=9/KILL", b"code=exited, status=120/n/a"),
                              (b"code=killed, status=9/KILL", b"code=killed, status=15/TERM"),
                              (b"code=exited, status=101/n/a", b"code=exited, status=121/n/a")):
            console = boots._Console()
            console.feed(prefix + first + b"\n" + prefix + second + b"\n")
            console.feed(b"arx-lookup.service: Main process exited, code=killed, status=15/TERM\n")
            message = str(boots.BootError("A transport deadline", step="EOF", events=console.events))
            self.assertNotIn("observer_", message)
            self.assertIn(" lookup_signal=term", message)

    def test_overflow_discards_even_a_split_match_and_all_future_bytes(self):
        console = boots._Console()
        for _ in range(console.LIMIT // 4096 - 1):
            console.feed(b"x" * 4096)
        console.feed(b"x" * (4096 - len(b"\nKernel")) + b"\nKernel panic\n")
        console.feed(b"Started arx-observer.service\n")
        self.assertEqual(console.events, {"serial", "overflow", "long-line"})
        self.assertEqual((console.remaining, console.partial), (0, b""))


class FinalDrain(unittest.TestCase):
    def setUp(self):
        self.now = 100 * 10**9
        self.clock = self.enterContext(patch.object(boots.time, "monotonic_ns", return_value=self.now))
        self.select = self.enterContext(patch.object(boots.select, "select", side_effect=ready))
        self.transport = boots._Transport(self.now + boots.REAP_NS)

    def drain(self, pipe):
        self.transport.pipe = pipe
        self.transport._final_drain()
        for c in self.select.call_args_list:
            self.assertEqual(c.args, ([pipe], [], [], 0))

    def test_byte_cap_stops_a_flood_without_waiting_for_eof(self):
        cap = boots._Transport.FINAL
        pipe = Pipe(b"x" * (cap - 1) + b"\nKernel panic\n" + b"x" * cap)
        self.drain(pipe)
        self.assertEqual(pipe.tell(), cap)
        self.assertEqual(pipe.reads, [boots._Transport.CHUNK] * (cap // boots._Transport.CHUNK))
        self.assertIs(self.transport.pipe, pipe)
        self.assertNotIn("panic", self.transport.console.events)

    def test_read_count_cap_bounds_trickling_short_reads(self):
        pipe = Pipe(b"x" * boots._Transport.FINAL)
        pipe.read = Mock(side_effect=lambda n: b"x")
        self.drain(pipe)
        self.assertEqual(pipe.read.call_count, boots._Transport.FINAL // boots._Transport.CHUNK)

    def test_eagain_not_ready_and_eof_stop_immediately_and_quietly(self):
        for error in (BlockingIOError(11, "private"), InterruptedError(), ValueError("closed")):
            with self.subTest(error=type(error).__name__):
                self.select.reset_mock()
                pipe = Pipe(b"Kernel panic\n")
                pipe.read = Mock(side_effect=error)
                self.drain(pipe)
                pipe.read.assert_called_once()
                self.assertIs(self.transport.pipe, pipe)
        self.select.reset_mock()
        pipe = Pipe()
        self.drain(pipe)
        self.assertEqual(pipe.reads, [boots._Transport.CHUNK])
        self.assertIs(self.transport.pipe, pipe)
        self.select.reset_mock(side_effect=True)
        self.select.return_value = ([], [], [])
        pipe = Pipe(b"Kernel panic\n")
        self.drain(pipe)
        self.assertEqual(pipe.reads, [])
        self.select.side_effect = ready
        self.select.reset_mock()
        pipe = Pipe(b"Kernel panic\n", open=False)
        self.drain(pipe)
        self.assertIsNone(self.transport.pipe)
        self.assertEqual(len(pipe.reads), 2)
        self.assertIn("panic", self.transport.console.events)
        self.transport._final_drain()

    def test_cleanup_reserve_is_never_spent(self):
        pipe = Pipe(b"Kernel panic\n" * 1000)
        self.clock.return_value = self.transport.stop
        self.drain(pipe)
        self.assertEqual((pipe.reads, self.select.call_count), ([], 0))
        # The cutoff passes mid-drain: no further poll or read, and no raise.
        self.clock.side_effect = [self.now, self.transport.stop + 1]
        self.drain(pipe)
        self.assertEqual(pipe.reads, [boots._Transport.CHUNK])
        self.assertEqual(self.select.call_count, 1)
        self.assertIn("panic", self.transport.console.events)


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
        self.select = stub(boots.select, "select", side_effect=ready)
        self.nonblocking = stub(boots.os, "set_blocking")
        self.sockets = [(Stream(FIRST), Stream()), (Stream(SECOND), Stream())]
        stub(boots, "socket").socketpair.side_effect = self.sockets
        self.procs = [Mock(pid=500 + i, returncode=None) for i in range(2)]
        for proc in self.procs:
            proc.stdout = Stream(fd=30)
            proc.poll.return_value = None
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

    def test_both_boots_place_the_proof_port_at_the_candidate_socket_device(self):
        self.run_job()
        socket = guest_units.units()["etc/systemd/system/arx-candidate.socket"]
        self.assertIn(b"ListenSpecial=/dev/vport0p1", socket.splitlines())
        self.assertEqual(self.launch.call_count, 2)
        for launch in self.launch.call_args_list:
            args = launch.args[0]
            devices = [args[i + 1] for i, arg in enumerate(args) if arg == "-device"]
            # PCI slot order, not the order of -device arguments, determines
            # the controller's virtio index. Port 1 must be on controller 0.
            self.assertCountEqual(devices, [
                "virtio-serial-pci,addr=0x4",
                "virtserialport,chardev=proof,name=org.arxcovo.nss,nr=1",
                "virtio-blk-pci,drive=d1,addr=0x5",
                "virtio-blk-pci,drive=d2,addr=0x6",
            ])
            assert_serial_controller_order(self, args)

    def test_controller_order_check_rejects_port_before_controller_with_slots_in_order(self):
        def argv(*devices):
            return ["-chardev", "socket,id=proof,fd=20,server=off",
                    *(x for device in devices for x in ("-device", device))]

        controller, port, d1, d2 = (
            "virtio-serial-pci,addr=0x4",
            "virtserialport,chardev=proof,name=org.arxcovo.nss,nr=1",
            "virtio-blk-pci,drive=d1,addr=0x5",
            "virtio-blk-pci,drive=d2,addr=0x6",
        )
        assert_serial_controller_order(self, argv(controller, port, d1, d2))
        # Same devices and PCI slots; only the -device argument order changes.
        for reordered in (argv(port, controller, d1, d2), argv(d1, port, d2, controller)):
            with self.assertRaisesRegex(AssertionError, "virtserialport precedes"):
                assert_serial_controller_order(self, reordered)
        # A controller slot above a disk still fails even when argv order is right.
        with self.assertRaisesRegex(AssertionError, "PCI slot"):
            assert_serial_controller_order(
                self, argv("virtio-serial-pci,addr=0x7", port, d1, d2))
        for devices in ((port, d1, d2), (controller, d1, d2),
                        (controller, controller, port, d1, d2)):
            with self.assertRaises(AssertionError):
                assert_serial_controller_order(self, argv(*devices))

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
            for fd in ("stdin", "stderr"):
                self.assertEqual(opts[fd], subprocess.DEVNULL)
            self.assertEqual(opts["stdout"], subprocess.PIPE)
            self.assertEqual(opts["bufsize"], 0)
            self.assertTrue(self.procs[i].stdout.closed)
            self.assertFalse(self.sockets[i][0].blocking)
            for flag, value in (("-accel", "tcg,thread=single"), ("-nic", "none"),
                                ("-serial", "stdio"), ("-monitor", "none"), ("-parallel", "none"),
                                ("-chardev", "socket,id=proof,fd=20,server=off"),
                                ("-kernel", "/proc/self/fd/10"), ("-initrd", "/proc/self/fd/11")):
                self.assertEqual(args.count(flag), 1)
                self.assertEqual(args[args.index(flag) + 1], value)
            self.assertEqual(args[args.index("-append") + 1],
                             "ro root=/dev/vda rootfstype=ext4 rootflags=noload panic=1 "
                             "console=ttyS0,115200n8 loglevel=7 systemd.log_target=console "
                             "systemd.log_level=info systemd.log_color=no systemd.show_status=yes")
            self.assertTrue(set(args).isdisjoint({"-net", "-netdev", "-virtfs", "-fsdev", "-enable-kvm"}))
            self.assertIn(f"fd={13 + i},set=2", args)
            self.assertIn("fd=12,set=1", args)
            self.assertEqual(sum("format=raw,readonly=on" in str(arg) for arg in args), 2)
            self.assertTrue(all(s.closed for s in self.sockets[i]))
        self.assertEqual(self.nonblocking.call_args_list, [call(30, False)] * 2)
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
        with self.assertRaisesRegex(boots.BootError, "A transport exit step=clean-exit"):
            self.run_job()
        self.assertEqual(self.launch.call_count, 1)
        self.assertTrue(all(s.closed for s in self.sockets[0]))

    def test_transport_loss_reaps_child_and_suppresses_private_diagnostics(self):
        self.procs[0].stdout = Stream(b"Linux version private\n")
        self.sockets[1][0].send = Mock(side_effect=BrokenPipeError("fixture"))
        with self.assertRaisesRegex(boots.BootError,
                                    "^B transport unavailable step=challenge-send console=none$") as caught:
            self.run_job()
        self.assertIsNone(caught.exception.__context__)
        self.kill.assert_called_once_with(501, 9)
        self.procs[1].wait.assert_called_once()
        self.assertTrue(all(s.closed for s in self.sockets[1]))

    def test_timeout_after_transfer_uses_remaining_job_budget_and_reaps(self):
        self.procs[0].wait.side_effect = [subprocess.TimeoutExpired("private", 79), -9]
        with self.assertRaisesRegex(boots.BootError, "A transport deadline step=clean-exit"):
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
        with self.assertRaisesRegex(boots.BootError, "A transport deadline step=READY"):
            self.run_job()
        self.assertEqual([args.args[-1] for args in self.select.call_args_list], [79, 39])
        self.kill.assert_called_once_with(500, 9)
        self.procs[0].wait.assert_called_once_with(timeout=1)

    def test_silent_proof_despite_console_wire_and_diagnostics_reaps_with_reserve(self):
        pipe = self.procs[0].stdout = Stream(
            FIRST + b"\n\xff::error::private\nsystemd[1]: arx-lookup.service: Main process exited, "
            b"status=216/GROUP private\nUnit private.service not found.\n")

        def stall(read, write, errors, timeout):
            if pipe in read:
                return [pipe], [], []
            self.clock.return_value = self.end - boots.REAP_NS
            return [], [], []

        self.select.side_effect = stall
        with self.assertRaises(boots.BootError) as failure:
            self.run_job()
        self.assertEqual(str(failure.exception), "A transport deadline step=READY "
                         "console=serial,systemd,unit-missing,lookup-credentials,lookup-failed")
        self.assertFalse(self.sockets[0][0].sent)
        self.kill.assert_called_once_with(500, 9)
        self.procs[0].wait.assert_called_once_with(timeout=2)
        self.assertTrue(pipe.closed)
        self.assertEqual(self.launch.call_count, 1)

    def test_late_stall_receiving_b_receipt_and_no_ack(self):
        stream = self.sockets[1][0]

        def stall(read, write, errors, timeout):
            if stream in read and stream.tell() > len(SECOND) - 32:
                self.clock.return_value = self.end - boots.REAP_NS
                return [], [], []
            return ready(read, write, errors, timeout)

        self.select.side_effect = stall
        with self.assertRaisesRegex(boots.BootError, "^B transport deadline step=receipt console=none$"):
            self.run_job()
        self.assertEqual(stream.sent, [b"B" + B + PIN + SIZE + BINDING])
        self.kill.assert_called_once_with(501, 9)
        self.procs[1].wait.assert_called_once_with(timeout=2)
        self.assertTrue(all(proc.stdout.closed for proc in self.procs))

    def test_ack_blocked_by_writer_distinct_from_waiting_for_eof(self):
        stream = self.sockets[0][0]
        stream.send = Mock(side_effect=[33, TimeoutError("private")])
        with self.assertRaisesRegex(boots.BootError, "^A transport deadline step=ACK console=none$"):
            self.run_job()
        self.kill.assert_called_once_with(500, 9)

    def test_drain_flood_past_cap_during_exit_without_changing_proof_or_awaiting_pipe_eof(self):
        proc = self.procs[0]
        pipe = proc.stdout = Stream(b"x" * boots._Console.LIMIT + b"Kernel panic\n")
        stream = self.sockets[0][0]
        reads = []

        def flood(read, write, errors, timeout):
            if read == [pipe] and not write:
                reads.append(timeout)
                if pipe.tell() > boots._Console.LIMIT:
                    proc.poll.return_value = 0
                    return [], [], []
                return [pipe], [], []
            if stream in read or stream in write:
                return [s for s in read if s is stream], write, []
            return ready(read, write, errors, timeout)

        self.select.side_effect = flood
        result = self.run_job()
        self.assertEqual(set(result), {"A", "B"})
        self.assertNotIn("console", str(result))
        self.assertGreater(len(reads), boots._Console.LIMIT // 4096)
        self.assertTrue(pipe.closed)
        self.kill.assert_not_called()

    def test_proof_eof_during_serial_burst_keeps_the_final_marker(self):
        # Each _ready turn drains one 4 KiB chunk, so proof EOF arrives with
        # most of the burst and the trailing marker still in the pipe.
        pipe = self.procs[0].stdout = Pipe(BURST)
        self.sockets[0] = (Stream(READY[:5]), Stream())
        boots.socket.socketpair.side_effect = self.sockets
        with self.assertRaises(boots.BootError) as failure:
            self.run_job()
        self.assertEqual(str(failure.exception), "A transport truncated step=READY console=serial,panic")
        self.assertNotIn("private", str(failure.exception))
        self.assertGreater(len(BURST), 2 * boots._Transport.CHUNK)
        self.assertEqual((pipe.taken, pipe.closed), (len(BURST), True))
        self.assertTrue(all(n <= boots._Transport.CHUNK for n in pipe.reads))
        self.kill.assert_called_once_with(500, 9)
        self.assertEqual(self.launch.call_count, 1)

    def test_child_exit_leaves_a_final_marker_that_is_still_reported(self):
        proc = self.procs[0]
        pipe = proc.stdout = Pipe()

        def exited():
            pipe.exit(BURST)
            return 1

        proc.poll.side_effect = exited
        proc.returncode = 1
        proc.wait.side_effect = [1]
        with self.assertRaises(boots.BootError) as failure:
            self.run_job()
        self.assertEqual(str(failure.exception), "A transport exit step=clean-exit console=serial,panic")
        self.assertEqual((pipe.taken, pipe.closed), (len(BURST), True))
        # After exit only zero-timeout polls ran: the drain never waited.
        exit_polls = self.select.call_args_list[-6:]
        self.assertEqual([c.args for c in exit_polls], [([pipe], [], [], 0)] * 6)
        self.assertEqual(proc.wait.call_args_list, [call(timeout=79)])
        self.kill.assert_not_called()
        self.assertEqual(self.launch.call_count, 1)

    def test_continuous_output_cannot_extend_deadline_or_hide_reap_failure(self):
        proc = self.procs[0]
        proc.stdout = Stream(b"x" * 16384)
        proc.wait.side_effect = subprocess.TimeoutExpired("private", 1)

        def flood(read, write, errors, timeout):
            self.clock.return_value += 40 * 10**9
            return [proc.stdout], [], []

        self.select.side_effect = flood
        with self.assertRaisesRegex(boots.BootError, "^A transport deadline step=READY console=serial,long-line$"):
            self.run_job()
        self.kill.assert_called_once_with(500, 9)
        proc.wait.assert_called_once_with(timeout=1)
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(all(s.closed for s in self.sockets[0]))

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
