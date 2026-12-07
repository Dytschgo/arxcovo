import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class ExecHierarchyParseScopeTests(unittest.TestCase):
    def test_exec_hierarchy_parse_is_windows_scoped_and_judged_by_parser_unit_tests(self):
        scope = "exec-hierarchy-parse"
        spec = SCOPES[scope]
        path = "crates/arxd/src/exec/hierarchy/parse.rs"
        test_filter = "exec::hierarchy::parse::tests::"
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
            "replace events -> Option<bool> with None": True,
            "replace > with >= in events": True,
            "replace && with || in classify_entry": True,
            "delete match arm 0 in classify_entry": True,
            "replace > with >= in locate": False,
            "replace && with || in tests::classify_entry": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)
