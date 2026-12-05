import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, check_inactive, in_scope, judge, matrix, pin_report


class MutantsScopeTests(unittest.TestCase):
    def test_cluster_membership_fence_is_cross_platform_and_membership_judged(self):
        scope = "cluster-membership-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/membership.rs"])
        self.assertEqual(judge(spec), ([], "cluster::membership::"))
        self.assertEqual(spec["shards"], 4)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/membership.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::membership::",
        )

    def test_cluster_pki_csr_fence_is_cross_platform_and_pki_judged(self):
        scope = "cluster-pki-csr-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/pki/csr.rs"])
        self.assertEqual(judge(spec), ([], "cluster::pki::"))
        self.assertEqual(spec["shards"], 2)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/pki/csr.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::pki::",
        )

    def test_dashboard_cpu_history_uses_only_aggregation_labels_and_tests(self):
        scope = "dashboard-cpu-history"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/cpu_history.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::cpu_history::tests::"))
        self.assertEqual(pin_report(spec), [])
        plan = matrix(scope)
        self.assertEqual(plan["scopes"]["include"], [
            {"scope": scope, "shards": 4, "platform": WINDOWS},
        ])
        self.assertEqual(plan["shards"]["include"], [
            {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
            for shard in range(4)
        ])
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::cpu_history::tests::",
        ))

        labels = {
            "replace Range::dimensions -> (i64, usize) with (0, 0)": True,
            "replace * with / in Range::series": True,
            "replace >= with > in Minute::mean": True,
            "replace <impl Default for MinuteHistory>::default -> Self with Default::default()": True,
            "replace slot -> usize with 0": True,
            "replace += with -= in MinuteHistory::record": True,
            "replace MinuteHistory::minute_mean -> Option<f64> with None": True,
            "replace >= with > in MinuteHistory::bucket_mean": True,
            "replace route -> Result<Response, ApiError> with Ok(Default::default())": False,
            "delete ! in respond": False,
            "replace MinuteHistory::pending_minute -> Option<i64> with None": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)


if __name__ == "__main__":
    unittest.main()
