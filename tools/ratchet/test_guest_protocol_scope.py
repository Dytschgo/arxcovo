import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestProtocolScopeTests(unittest.TestCase):
    def test_guest_protocol_uses_only_framing_and_validation_labels_and_tests(self):
        scope = "guest-protocol"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/protocol.rs"
        test_filter = "protocol::tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 4, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
                for shard in range(4)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            f"--cargo-arg=--lib --cargo-test-arg={test_filter}",
        ))

        for label, allowed in {
            "replace read_frame -> Result<Option<M>, ProtocolError> with Ok(None)": True,
            "delete ! in read_bounded_payload": True,
            "replace Payload::json -> &str with \"\"": True,
            "replace && with || in decode": True,
            "delete ! in <impl Message for Request>::validate": True,
            "replace != with == in <impl Message for Response>::validate": True,
            "replace write_frame -> Result<(), ProtocolError> with Ok(())": True,
            "replace write_bounded_frame -> Result<(), ProtocolError> with Ok(())": False,
            "replace validate_id -> Result<(), ProtocolError> with Ok(())": True,
            "replace <impl Drop for Payload>::drop with ()": False,
            "replace <impl fmt::Display for ProtocolError>::fmt -> fmt::Result with Ok(Default::default())": False,
            "replace && with || in tests::decode": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)
