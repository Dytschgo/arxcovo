import unittest

from collect_mutants import SCOPES, canonical_command, check_inactive, judge, pin_report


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


if __name__ == "__main__":
    unittest.main()
