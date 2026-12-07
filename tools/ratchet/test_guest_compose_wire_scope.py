import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeWireScopeTests(unittest.TestCase):
    def test_guest_compose_wire_uses_only_request_field_labels_and_tests(self):
        scope = "guest-compose-wire"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/wire.rs"
        test_filter = "compose::wire::tests::"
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
            "replace set_once -> Result<(), A::Error> with Ok(())": True,
            "replace RequestFields::has_remaining -> bool with false": True,
            "replace || with && in RequestFields::has_remaining": True,
            "replace take_field with Ok(())": False,
            "replace has_remaining -> bool with false": False,
            "replace || with && in tests::RequestFields::has_remaining": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/wire/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace RequestFields::has_remaining -> bool with false"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))
