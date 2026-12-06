"""Check the production visibility of the Linux owner-custody issuer."""

from pathlib import Path
import re
import unittest


SOURCE = (
    Path(__file__).resolve().parents[3]
    / "crates/arxd/src/vm/linux_test_admission/owner_custody.rs"
)


class LinuxOwnerCustodyVisibilityTests(unittest.TestCase):
    def test_vm_siblings_can_use_proofs_but_cannot_implement_witnesses_or_issue_them(self):
        source = SOURCE.read_text(encoding="utf-8")
        for witness in ("ScopeWitness", "ChildWitness", "EndpointWitness"):
            with self.subTest(witness=witness):
                self.assertRegex(source, rf"(?m)^trait {witness}\b")

        for proof, issuer in (
            ("InstalledOwnerScope", "attest"),
            ("OwnerChildProof", "observe"),
            ("EndpointProof", "observe"),
        ):
            with self.subTest(proof=proof):
                fields = re.search(
                    rf"(?ms)^pub\(in crate::vm\) struct {proof}(.*?)(?=^impl {proof})",
                    source,
                ).group(1)
                self.assertNotRegex(fields, r"\bpub\b")
                implementation = re.search(
                    rf"(?ms)^impl {proof} \{{(.*?)^\}}", source
                ).group(1)
                self.assertRegex(implementation, rf"(?m)^    fn {issuer}\(")
