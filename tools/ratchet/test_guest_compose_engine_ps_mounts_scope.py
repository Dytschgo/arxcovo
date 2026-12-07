import re
import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report

PATH = "crates/arx-guest/src/compose/engine.rs"


class GuestComposeEnginePsMountsScopeTests(unittest.TestCase):
    def test_guest_compose_engine_ps_mounts_uses_only_attribution_and_mount_labels_and_tests(self):
        scope = "guest-compose-engine-ps-mounts"
        spec = SCOPES[scope]
        test_filter = "compose::engine::tests::"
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
            "replace parse_ps_attributed -> Option<Vec<ObservedContainer>> with None": True,
            "replace parse_ps_attributed -> Option<Vec<ObservedContainer>> with Some(vec![])": True,
            "replace != with == in parse_ps_attributed": True,
            "delete match arm \"running\" in parse_ps_attributed": True,
            "replace parse_container_mounts -> Option<Vec<ContainerMount>> with None": True,
            "delete ! in parse_container_mounts": True,
            "replace || with && in parse_container_mounts": True,
            "replace > with >= in parse_container_mounts": True,
            "replace parse_ps -> Option<Vec<ServiceView>> with None": True,
            "replace parse_json_objects -> Option<Vec<serde_json::Value>> with None": False,
            "replace find_label -> Option<&'a str> with None": False,
            "replace is_container_id -> bool with true": False,
            "replace to_service_views -> Vec<ServiceView> with vec![]": False,
            "replace compose_ps -> Invocation with Default::default()": False,
            "replace container_inspect_mounts -> Invocation with Default::default()": False,
            "replace parse_ps_extra -> bool with true": False,
            "replace == with != in tests::parse_ps": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/compose/engine/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace parse_ps -> Option<Vec<ServiceView>> with None"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_compose_engine_ps_mounts_shares_no_label_with_the_inventory_scope(self):
        ps_mounts = SCOPES["guest-compose-engine-ps-mounts"]
        inventory = SCOPES["guest-compose-engine"]
        self.assertEqual(ps_mounts["files"], inventory["files"])
        for function, outputs in {
            "parse_ps_attributed": ["Option<Vec<ObservedContainer>> with None"],
            "parse_container_mounts": ["Option<Vec<ContainerMount>> with Some(vec![])"],
            "parse_ps": ["Option<Vec<ServiceView>> with None"],
            "parse_json_objects": ["Option<Vec<serde_json::Value>> with None"],
            "find_label": ["Option<&'a str> with None"],
            "is_container_id": ["bool with true", "bool with false"],
            "parse_network_inventory": ["NetworkObservation with Default::default()"],
            "parse_volume_inventory": ["VolumeObservation with Default::default()"],
            "to_service_views": ["Vec<ServiceView> with vec![]"],
        }.items():
            labels = [f"replace {function} -> {output}" for output in outputs]
            labels += [f"replace == with != in {function}", f"delete ! in {function}",
                       f"replace > with >= in {function}", f"delete match arm \"x\" in {function}"]
            for label in labels:
                with self.subTest(label=label):
                    mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:1:1: {label}"}
                    self.assertFalse(in_scope(ps_mounts, mutant) and in_scope(inventory, mutant))
                    self.assertTrue(in_scope(ps_mounts, mutant) or in_scope(inventory, mutant))
        for function in ["parse_ps_attributed", "parse_container_mounts", "parse_ps"]:
            with self.subTest(function=function):
                self.assertIsNone(re.search(inventory["include_re"], f"{PATH}:1:1: delete ! in {function}"))
