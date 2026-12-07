import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeEngineScopeTests(unittest.TestCase):
    def test_guest_compose_engine_uses_only_inventory_labels_and_tests(self):
        scope = "guest-compose-engine"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/engine.rs"
        test_filter = "compose::engine::tests::"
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
            "replace parse_json_objects -> Option<Vec<serde_json::Value>> with None": True,
            "replace > with >= in parse_json_objects": True,
            "replace find_label -> Option<&'a str> with None": True,
            "replace is_container_id -> bool with true": True,
            "delete ! in parse_network_inventory": True,
            "replace == with != in parse_volume_inventory": True,
            "replace to_service_views -> Vec<ServiceView> with vec![]": True,
            "replace parse_ps_attributed -> Option<Vec<ObservedContainer>> with None": False,
            "replace parse_container_mounts -> Option<Vec<ContainerMount>> with None": False,
            "replace compose_ps -> Invocation with Default::default()": False,
            "replace == with != in tests::find_label": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/engine/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace find_label -> Option<&'a str> with None"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))
