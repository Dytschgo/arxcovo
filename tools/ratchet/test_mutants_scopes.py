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

    def test_cluster_pki_preproof_fence_limits_mutations_to_in_memory_contracts(self):
        spec = SCOPES["cluster-pki-preproof-fence"]
        path = "crates/arxd/src/cluster/pki/preproof.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "cluster::pki::"))
        self.assertEqual(spec["shards"], 2)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        labels = (
            "replace <impl std::fmt::Display for Refused>::fmt -> std::fmt::Result with Ok(Default::default())",
            "replace <impl std::fmt::Debug for BootstrapVerifier>::fmt -> std::fmt::Result with Ok(Default::default())",
            "replace <impl ServerCertVerifier for BootstrapVerifier>::supported_verify_schemes -> Vec<SignatureScheme> with vec![]",
            "replace > with >= in client_config",
            "replace || with && in check_voters",
        )
        for label in labels:
            with self.subTest(label=label):
                self.assertRegex(f"{path}:102:23: {label}", spec["include_re"])

        for function in ("anchor", "anchor_inner", "AnchoredClient::redeem", "test_config",
                         "<impl ServerCertVerifier for BootstrapVerifier>::verify_server_cert"):
            with self.subTest(function=function):
                self.assertNotRegex(
                    f"{path}:309:18: replace {function} -> Result<(), Refused> with Err(Refused)",
                    spec["include_re"],
                )


if __name__ == "__main__":
    unittest.main()
