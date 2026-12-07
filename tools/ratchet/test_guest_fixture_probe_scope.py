import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestFixtureProbeScopeTests(unittest.TestCase):
    def test_guest_fixture_probe_uses_only_fixture_grammar_labels_and_tests(self):
        scope = "guest-fixture-probe"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/fixture_probe.rs"
        test_filter = "fixture_probe::tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
        self.assertNotIn("exclude_re", spec)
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
            "replace Plan::valid -> bool with true": True,
            "replace || with && in Plan::valid": True,
            "replace < with <= in Binding::valid": True,
            "replace Attempt::validate -> Result<(), ProtocolError> with Ok(())": True,
            "replace Probe::drift -> bool with false": True,
            "replace >= with < in Probe::valid": True,
            "replace <impl Message for Request>::validate -> Result<(), ProtocolError> with Ok(())": True,
            "delete ! in <impl Message for Request>::validate": True,
            "replace < with <= in <impl Message for Reply>::validate": True,
            "replace read_frame -> Result<Option<M>, ProtocolError> with Ok(None)": True,
            "replace - with / in read_frame": True,
            "replace - with + in write_frame": True,
            "replace == with != in Probe::matches": True,
            "replace valid -> bool with true": False,
            "replace Row::valid -> bool with true": False,
            "replace Probe::valid_port -> bool with true": False,
            "replace <impl Message for Response>::validate -> Result<(), ProtocolError> with Ok(())": False,
            "replace read_frame_slow -> Result<Option<M>, ProtocolError> with Ok(None)": False,
            "replace == with != in tests::Probe::matches": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/fixture_probe/tests.rs"),
            ("arx-guest", "crates/arx-guest/src/protocol.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace - with + in write_frame"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_fixture_probe_shares_no_label_with_the_guest_protocol_scope(self):
        fixture = SCOPES["guest-fixture-probe"]
        protocol = SCOPES["guest-protocol"]
        owners = {fixture["files"][0]: fixture, protocol["files"][0]: protocol}
        self.assertEqual(len(owners), 2)
        for path, owner in owners.items():
            for label in [
                "replace read_frame -> Result<Option<M>, ProtocolError> with Ok(None)",
                "replace write_frame -> Result<(), ProtocolError> with Ok(())",
                "replace <impl Message for Request>::validate -> Result<(), ProtocolError> with Ok(())",
            ]:
                with self.subTest(path=path, label=label):
                    mutant = {"package": "arx-guest", "file": path, "name": f"{path}:1:1: {label}"}
                    self.assertEqual([in_scope(fixture, mutant), in_scope(protocol, mutant)],
                                     [owner is fixture, owner is protocol])
