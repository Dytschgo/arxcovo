import re
import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report

PATH = "crates/arx-guest/src/compose/engine.rs"
BUILDERS = [
    "global", "compose_with_file", "compose", "image_inspect", "image_pull", "volume_list",
    "volume_label", "volume_mountpoint", "volume_create", "compose_up", "compose_recreate_file",
    "compose_recreate", "compose_stop", "compose_down", "container_stop", "container_rm",
    "container_inspect_mounts", "network_list", "network_rm", "compose_ps",
]
INVENTORY = [
    "parse_json_objects", "find_label", "is_container_id", "parse_network_inventory",
    "parse_volume_inventory", "to_service_views",
]
PS_AND_MOUNTS = ["parse_ps_attributed", "parse_container_mounts", "parse_ps"]


def mutant(label, path=PATH, package="arx-guest"):
    return {"package": package, "file": path, "name": f"{path}:123:4: {label}"}


def labels(function, returns):
    return [
        f"replace {function} -> {returns} with Default::default()",
        f"replace {function} -> {returns} with vec![]",
        f"replace == with != in {function}",
        f"delete ! in {function}",
    ]


class GuestComposeEngineInvocationsScopeTests(unittest.TestCase):
    def test_scope_uses_only_invocation_builder_labels_and_tests(self):
        scope = "guest-compose-engine-invocations"
        spec = SCOPES[scope]
        test_filter = "compose::engine::invocation_tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [PATH])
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
            "replace global -> Vec<String> with vec![]": True,
            "replace compose_with_file -> Vec<String> with vec![String::new()]": True,
            "replace compose -> Vec<String> with vec![\"xyzzy\".into()]": True,
            "replace image_inspect -> Invocation with Default::default()": True,
            "replace volume_create -> Invocation with Default::default()": True,
            "replace compose_recreate_file -> Invocation with Default::default()": True,
            "replace compose_ps -> Invocation with Default::default()": True,
            "replace network_rm -> Invocation with Default::default()": True,
            "replace compose_upgrade -> Invocation with Default::default()": False,
            "replace global_config -> Vec<String> with vec![]": False,
            "replace rotation_compose_file -> String with String::new()": False,
            "replace == with != in tests::compose_ps": False,
            "replace == with != in invocation_tests::compose_ps": False,
        }.items():
            with self.subTest(label=label):
                self.assertEqual(in_scope(spec, mutant(label)), allowed)

        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/compose/engine/invocation_tests.rs"),
            ("arx-guest", "crates/arx-guest/src/compose/layout.rs"),
        ]:
            with self.subTest(package=package, source=source):
                label = "replace compose_ps -> Invocation with Default::default()"
                self.assertFalse(in_scope(spec, mutant(label, source, package)))

    def test_scope_covers_every_builder(self):
        spec = SCOPES["guest-compose-engine-invocations"]
        for function in BUILDERS:
            returns = "Vec<String>" if function in {"global", "compose_with_file", "compose"} else "Invocation"
            for label in labels(function, returns):
                with self.subTest(label=label):
                    self.assertTrue(in_scope(spec, mutant(label)))

    def test_scope_shares_no_label_with_inventory_or_ps_and_mount_parsers(self):
        invocations = SCOPES["guest-compose-engine-invocations"]
        inventory = SCOPES["guest-compose-engine"]
        self.assertEqual(invocations["files"], inventory["files"])
        self.assertNotEqual(invocations["lib_tests"], inventory["lib_tests"])
        for function in INVENTORY:
            for label in labels(function, "Option<Vec<serde_json::Value>>"):
                with self.subTest(label=label):
                    self.assertTrue(in_scope(inventory, mutant(label)))
                    self.assertFalse(in_scope(invocations, mutant(label)))
        for function in PS_AND_MOUNTS:
            for label in labels(function, "Option<Vec<ServiceView>>"):
                with self.subTest(label=label):
                    self.assertFalse(in_scope(invocations, mutant(label)))
                    self.assertFalse(in_scope(inventory, mutant(label)))
        for function in BUILDERS:
            for label in labels(function, "Invocation"):
                with self.subTest(label=label):
                    self.assertFalse(in_scope(inventory, mutant(label)))
        self.assertIsNone(re.search(invocations["include_re"], mutant("replace parse_ps -> Option<Vec<ServiceView>> "
                                                                     "with None")["name"]))


if __name__ == "__main__":
    unittest.main()
