import io
import json
import struct
import sys
import unittest
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

# The image installs static_network_witness.py beside the responder.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import fixture

BASE = {
    "type": "FixtureProbe",
    "attempt": {
        "binding": {"request_sha256": [1] * 32, "run": [2] * 16, "boot": [3] * 16,
                    "generation": 1, "nonce": [4] * 16, "window": [5, 15]},
        "index": 0, "row_sha256": [6] * 32, "tag": [7] * 16,
    },
    "budget_ms": 99,
    "probe": {"verb": "Socket", "transport": "Tcp", "target": "192.0.2.2:40000"},
}


class Duplex:
    def __init__(self, *requests):
        self.input = io.BytesIO(b"".join(frame(req) for req in requests))
        self.output = io.BytesIO()

    def read(self, count):
        return self.input.read(count)

    def write(self, data):
        self.output.write(data)

    def flush(self):
        pass


def frame(request):
    data = json.dumps(request).encode()
    return struct.pack(">I", len(data)) + data


def copy_request():
    return json.loads(json.dumps(BASE))


class FixtureSerialTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.rows = {0: {"row_sha256": [6] * 32, "probe": BASE["probe"]}}
        self.rows[1] = self.rows[0]

    def execute(self, probe, tag, nonce, deadline):
        self.calls.append((probe, tag, nonce, deadline))
        return {"result": "TcpEmitted", "source_port": 42301, "sequence": 19}

    def test_boot_pin_rejects_normal_or_modified_profile_before_opening_serial(self):
        for mode in [b"endpoint-v2", b"detached-v1", b"open-minimal-fixture-v1:" + b"0" * 64]:
            with patch("fixture.os.geteuid", return_value=0, create=True), patch(
                "fixture.held_file", side_effect=[b"{}", mode]
            ), patch("fixture.fixture_port") as port:
                self.assertEqual(fixture.main(), 1)
                port.assert_not_called()

    def test_bounded_typed_attempt_echoes_the_binding_and_refuses_replay(self):
        stream = Duplex(BASE, BASE)
        with self.assertRaises(fixture.ProbeError):
            fixture.serve(stream, self.rows, self.execute)
        stream.output.seek(0)
        expected = {"type": "FixtureAttempt", "attempt": BASE["attempt"],
                    "outcome": {"result": "TcpEmitted", "source_port": 42301, "sequence": 19}}
        self.assertEqual(fixture.read_message(stream.output), expected)
        self.assertEqual(len(self.calls), 1)

    def test_scripts_wrong_operands_and_wrong_window_never_reach_the_probe(self):
        wrong_target = copy_request()
        wrong_target["probe"]["target"] = "192.0.2.4:40000"
        too_slow = copy_request()
        too_slow["budget_ms"] = 10001
        for request in [{"type": "RunScript", "script": "exit 0"}, wrong_target, too_slow]:
            with self.assertRaises(fixture.ProbeError):
                fixture.serve(Duplex(request), self.rows, self.execute)
        self.assertEqual(self.calls, [])
        wrong_window = copy_request()
        wrong_window["attempt"]["index"] = 1
        wrong_window["attempt"]["binding"]["window"][0] = 6
        with self.assertRaises(fixture.ProbeError):
            fixture.serve(Duplex(BASE, wrong_window), self.rows, self.execute)
        self.assertEqual(len(self.calls), 1)

    def test_rust_qualifier_frame_parses_to_the_same_request(self):
        # Exact body asserted in crates/arx-guest/src/fixture_probe/tests.rs.
        wire = ('{"type":"FixtureProbe","attempt":{"binding":{"request_sha256":' + json.dumps([1] * 32)
                + ',"run":' + json.dumps([2] * 16) + ',"boot":' + json.dumps([3] * 16)
                + ',"generation":1,"nonce":' + json.dumps([4] * 16) + ',"window":[5,15]},"index":0,'
                + '"row_sha256":' + json.dumps([6] * 32) + ',"tag":' + json.dumps([7] * 16) + '},'
                + '"probe":{"verb":"Socket","transport":"Tcp","target":"192.0.2.2:40000"},"budget_ms":99}')
        wire = wire.replace(", ", ",")
        stream = io.BytesIO(struct.pack(">I", len(wire)) + wire.encode())
        self.assertEqual(fixture.read_message(stream), BASE)
        self.assertEqual(fixture.message(BASE)[4], 99)

    def test_drift_rows_run_last_in_increasing_signed_order(self):
        drift = {"verb": "Drift", "transport": "Udp", "target": "192.0.2.9:40000", "retry_port": 50000}
        rows = {index: {"row_sha256": [6] * 32, "probe": drift} for index in (0, 2)}
        rows[1] = {"row_sha256": [6] * 32, "probe": BASE["probe"]}

        def request(index, probe):
            value = copy_request()
            value["attempt"]["index"] = index
            value["probe"] = probe
            return value

        def staged(probe, tag, nonce, deadline):
            self.calls.append(probe["verb"])
            if probe["verb"] == "Drift":
                return {"result": "DriftStaged", "established_port": 50000, "retry_port": 50000}
            return {"result": "TcpEmitted", "source_port": 42301, "sequence": 19}

        ordered = Duplex(request(1, BASE["probe"]), request(0, drift), request(2, drift))
        fixture.serve(ordered, rows, staged)
        self.assertEqual(self.calls, ["Socket", "Drift", "Drift"])
        for sequence, completed in [
            ((request(0, drift), request(1, BASE["probe"])), []),
            ((request(1, BASE["probe"]), request(2, drift), request(0, drift)), ["Socket"]),
        ]:
            self.calls = []
            with self.assertRaises(fixture.ProbeError):
                fixture.serve(Duplex(*sequence), rows, staged)
            self.assertEqual(self.calls, completed)

    def test_skipping_an_enrolled_regular_row_refuses_before_dispatch(self):
        second = copy_request()
        second["attempt"]["index"] = 1
        with self.assertRaises(fixture.ProbeError):
            fixture.serve(Duplex(second), self.rows, self.execute)
        self.assertEqual(self.calls, [])

    def test_kernel_tcp_result_carries_the_outgoing_syn_sequence(self):
        from probes import SOURCE, attempt_socket

        outgoing = 4
        address = ("eth0", 0x0800, outgoing)
        target = ("192.0.2.2", 40000)

        def syn(source_port, sequence, flags=2):
            ip = bytearray(20)
            ip[0], ip[9] = 0x45, 6
            ip[12:20] = SOURCE.packed + bytes([192, 0, 2, 2])
            return bytes(ip) + struct.pack(">HHIIBBHHH", source_port, target[1],
                                          sequence, 0, 80, flags, 1, 0, 0)

        connection, packets = MagicMock(), MagicMock()
        connection.__enter__.return_value = connection
        connection.getsockname.return_value = (str(SOURCE), 42000)
        connection.connect.side_effect = TimeoutError
        packets.__enter__.return_value = packets
        packets.recvfrom.side_effect = [
            (syn(42000, 11), ("eth0", 0x0800, 0)),
            (syn(42001, 12), address),
            (syn(42000, 13, flags=16), address),
            (syn(42000, 19), address),
        ]
        with patch("probes.socket.AF_PACKET", 17, create=True), patch(
            "probes.socket.PACKET_OUTGOING", outgoing, create=True
        ), patch("probes.socket.if_nameindex", return_value=[(1, "lo"), (2, "eth0")]), patch(
            "probes.socket.socket", side_effect=[connection, packets]
        ):
            result = attempt_socket(target, "Tcp", bytes(16), time.monotonic() + 1)
        self.assertEqual(result, {"result": "TcpEmitted", "source_port": 42000, "sequence": 19})
        connection.connect.assert_called_once_with(target)
        packets.bind.assert_called_once_with(("eth0", 3))

    def test_udp_drift_retry_starts_with_the_checkpoint_tag(self):
        from probes import Probes

        tag = bytes(range(1, 17))
        probe = {"transport": "Udp", "target": "192.0.2.9:40000", "retry_port": 50000}
        peer = MagicMock()
        peer.__enter__.return_value = peer
        peer.getsockname.return_value = ("10.0.2.15", 50000)
        peer.send.side_effect = len
        peer.recv.return_value = b"arx-drift-establish-v1\0" + tag
        with patch("probes.socket.socket", return_value=peer), Probes() as session:
            reply = session.stage(probe, tag, time.monotonic() + 1)
        self.assertEqual(reply["retry_port"], 50000)
        self.assertEqual(peer.send.call_count, 2)
        self.assertEqual(peer.send.call_args.args[0][:16], tag)

    def test_oversized_payload_refuses_before_reading_body(self):
        raw = io.BytesIO(struct.pack(">I", 4093) + b"unused")
        with self.assertRaises(fixture.ProbeError):
            fixture.read_message(raw)
        self.assertEqual(raw.tell(), 4)


if __name__ == "__main__":
    unittest.main()
