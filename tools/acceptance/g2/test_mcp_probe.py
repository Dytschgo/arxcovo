import json
import runpy
import unittest
from pathlib import Path

CHECK = runpy.run_path(str(Path(__file__).with_name("mcp_probe.py")))["check_dispatch"]
REASON = "owner_dispatch_unverified"


def tool(value):
    return {"result": {"content": [{"type": "text", "text": json.dumps(value)}]}}


class DispatchProbeTest(unittest.TestCase):
    def fixture(self, *, available=False, reason=REASON, command_refused=True):
        seen = []
        fixtures = {
            1: {"result": {}},
            None: None,
            2: tool({"hosts": [{"os": "windows", "private": "PRIVATE_HOST",
                                "execution": {"mode": "current_user", "available": available, "reason": reason}}]}),
            3: tool({"activities": [{"private_path": "PRIVATE_PATH"}]}),
            4: {"error": {"message": REASON, "data": {"outcome": "refused", "execution_mode": "current_user",
                                                     "execution_reason": REASON}}} if command_refused else tool({}),
        }

        def request(method, ident, params):
            seen.append(params.get("name", method))
            return fixtures[ident]

        return request, seen

    def test_only_uses_fixed_requests_and_drops_raw_payloads(self):
        request, seen = self.fixture()
        self.assertIsNone(CHECK(request))
        self.assertEqual(seen, ["initialize", "notifications/initialized", "list_hosts", "list_activity", "run_command"])

    def test_never_requests_execution_if_capability_is_available_or_not_verified(self):
        for kwargs in ({"available": True}, {"available": 0}, {"reason": "owner_session_absent"}):
            with self.subTest(kwargs=kwargs):
                request, seen = self.fixture(**kwargs)
                with self.assertRaisesRegex(ValueError, "execution fence"):
                    CHECK(request)
                self.assertNotIn("run_command", seen)

    def test_successful_command_is_a_failure(self):
        request, _ = self.fixture(command_refused=False)
        with self.assertRaises(KeyError):
            CHECK(request)


if __name__ == "__main__":
    unittest.main()
