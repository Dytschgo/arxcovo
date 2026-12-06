import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class VmQemuArgsScopeTests(unittest.TestCase):
    def test_vm_qemu_args_uses_only_validation_and_builder_labels_and_tests(self):
        scope = "vm-qemu-args"
        spec = SCOPES[scope]
        path = "crates/arxd/src/vm/qemu_args.rs"
        test_filter = "vm::qemu_args::tests::"
        self.assertEqual(spec["package"], "arxd")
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
            "replace info_args -> Vec<String> with vec![]": True,
            "replace != with == in SnapshotInfo<'a>::checked": True,
            "replace > with >= in create_args": True,
            "delete ! in held_executable": True,
            "replace || with && in custodied_policy": True,
            "replace && with || in bind": True,
            "replace cd with ()": True,
            "replace block with ()": True,
            "replace block_path with ()": False,
            "replace CommandPlan<'a>::args -> &[String] with &[]": False,
            "replace > with >= in tests::create_args": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)
