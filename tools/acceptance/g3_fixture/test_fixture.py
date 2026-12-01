import io
import json
import struct
import unittest
from unittest.mock import patch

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
        return {"result": "Emitted", "source_port": 42301}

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
                    "outcome": {"result": "Emitted", "source_port": 42301}}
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

    def test_oversized_payload_refuses_before_reading_body(self):
        raw = io.BytesIO(struct.pack(">I", 4093) + b"unused")
        with self.assertRaises(fixture.ProbeError):
            fixture.read_message(raw)
        self.assertEqual(raw.tell(), 4)


if __name__ == "__main__":
    unittest.main()

