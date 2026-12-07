import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeRenderScopeTests(unittest.TestCase):
    def test_guest_compose_render_uses_only_renderer_labels_and_tests(self):
        scope = "guest-compose-render"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/render.rs"
        test_filter = "compose::render::tests::"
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
            "replace render -> String with String::new()": True,
            "replace render_service with ()": True,
            "replace render_service_env_and_ports with ()": True,
            "delete ! in render_service_env_and_ports": True,
            "delete ! in render_service_storage_and_labels": True,
            "delete ! in render_top_level_resources": True,
            "replace line with ()": True,
            "replace render_other with ()": False,
            "replace tests::render with ()": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/render/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                mutant = {"package": package, "file": source, "name": f"{source}:123:4: replace line with ()"}
                self.assertFalse(in_scope(spec, mutant))
