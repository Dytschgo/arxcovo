import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeManifestScopeTests(unittest.TestCase):
    def test_guest_compose_manifest_uses_only_environment_validation_labels_and_tests(self):
        scope = "guest-compose-manifest"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/manifest.rs"
        test_filter = "compose::manifest::tests::"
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
            "replace check_environment -> Result<(), ManifestRule> with Ok(())": True,
            "replace <= with > in check_environment": True,
            "replace += with *= in check_environment": True,
            "replace is_env_name -> bool with true": True,
            "delete ! in is_env_name": True,
            "replace check with Ok(())": False,
            "delete ! in is_slot_name": False,
            "delete ! in tests::is_env_name": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/manifest/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                mutant = {"package": package, "file": source, "name": f"{source}:123:4: delete ! in is_env_name"}
                self.assertFalse(in_scope(spec, mutant))
