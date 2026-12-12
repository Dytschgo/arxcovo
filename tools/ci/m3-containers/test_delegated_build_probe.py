"""Exercise the C14 campaign against the A10 broker helper API without provisioning."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

HERE = Path(__file__).parent
C14 = runpy.run_path(str(HERE / "delegated-build-probe.py"))
A10 = runpy.run_path(str(HERE / "executor-probe.py"))


class BrokerLifecycleTests(unittest.TestCase):
    def test_campaign_stops_its_broker_and_requires_exactly_one_scoped_drain(self):
        for drain_count in (1, 0, 2):
            with self.subTest(drain_count=drain_count), tempfile.TemporaryDirectory() as temp:
                root = Path(temp) / "fixture"
                end = time.monotonic() + 30
                evidence = C14["Evidence"]()
                output = StringIO()
                wrapper = MagicMock()
                wrapper.poll.return_value = 0
                founder = Mock()
                founder.poll.return_value = None
                founder.wait.return_value = 0
                # Fail just after broker readiness so this test exercises teardown without a build.
                start_daemon = Mock(side_effect=[founder, ValueError("fixture join refusal")])
                wait_broker = Mock(return_value=42)
                command = Mock(side_effect=["", "", "ARX_EXEC_DRAIN confirmed\n" * drain_count])

                overrides = {
                    "wrapper_ready": Mock(),
                    "configure": Mock(),
                    "read": Mock(return_value=json.dumps({"key": [0] * 32}).encode("ascii")),
                    "start": start_daemon,
                    "ready": Mock(),
                    "owner": Mock(return_value=b"\x0barxje1-test"),
                    "private_cgroup": Mock(),
                }
                broker_io = {
                    "UNIT": root / "mock-cgroup",
                    "properties": Mock(side_effect=[
                        {"LoadState": "not-found"},
                        {"LoadState": "loaded", "Description": root.name},
                    ]),
                    "command": command,
                }
                with (
                    patch.dict(C14["campaign"].__globals__, overrides),
                    patch.dict(A10["start"].__globals__, broker_io),
                    patch.object(C14["socket"], "socket") as transport,
                    patch.object(C14["subprocess"], "Popen", return_value=wrapper),
                    redirect_stdout(output),
                ):
                    transport.return_value.getsockname.return_value = ("127.0.0.1", 12345)
                    C14["staged_scope"](
                        root,
                        lambda _owned: C14["campaign"](
                            root, "127.0.0.1", (), {**A10, "wait_ready": wait_broker}, end, evidence
                        ),
                        Mock(),
                        evidence,
                        end,
                    )

                calls = command.call_args_list
                log = output.getvalue()
                self.assertEqual([call.args[2] for call in calls], ["unit-start", "unit-stop", "journal"], log)
                prefix = "--property=SyslogIdentifier="
                identifiers = [arg.removeprefix(prefix) for arg in calls[0].args[0]
                               if isinstance(arg, str) and arg.startswith(prefix)]
                self.assertEqual(len(identifiers), 1)
                self.assertRegex(identifiers[0], r"^arx-c14-[a-f0-9]{32}$")
                self.assertIn(f"SYSLOG_IDENTIFIER={identifiers[0]}", calls[2].args[0])
                self.assertEqual([call.args[1:] for call in start_daemon.call_args_list],
                                 [("a", "create-founder"), ("b", "join")])
                wait_broker.assert_called_once()
                founder.send_signal.assert_called_once_with(C14["signal"].SIGTERM)

                closed = drain_count == 1
                self.assertEqual(log.count("C14 first"), 1)
                self.assertIn("C14 first checkpoint=join category=invalid", log)
                self.assertIn(f"C14 close starts=1 closes=1 broker={int(closed)} mcp=1", log)
                self.assertIn("C14 cleanup wrapper_reaped=1", log)
                self.assertIn(f"C14 process closure={'confirmed' if closed else 'unconfirmed'}", log)
                self.assertIn(f"C14 staging cleanup={'removed' if closed else 'retained'}", log)
                self.assertEqual(evidence.confirmed_close, closed)
                self.assertEqual(root.exists(), not closed)
                self.assertTrue(evidence.failed)
