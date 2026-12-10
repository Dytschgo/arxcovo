from pathlib import Path
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/ratchet.yml"


class RatchetWorkflowTest(unittest.TestCase):
    def test_pr_job_deadline_leaves_room_for_clippy_and_other_steps(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        _, job, definition = workflow.partition("\n  ratchet:\n")
        self.assertTrue(job, "The ratchet PR job is missing")
        header = definition.split("\n    steps:\n", 1)[0]
        self.assertIn("    timeout-minutes: 8", header.splitlines())
