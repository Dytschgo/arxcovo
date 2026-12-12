"""Check the reviewed PR and manual job contract without a hosted runner."""

import os
from pathlib import Path
import re
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = (ROOT / ".github/workflows/linux-paired-nss-live.yml").read_text("utf-8")
HEADER, JOBS = WORKFLOW.split("\njobs:\n")
PR, LIVE = JOBS.split("\n  live:\n")


class Workflow(unittest.TestCase):
    def test_only_pr_contract_and_manual_pair(self):
        self.assertEqual(re.findall(r"^  (\w+):", HEADER, re.M),
                         ["workflow_dispatch", "pull_request", "contents", "actions"])
        self.assertIn("  workflow_dispatch:\n    inputs:\n      expected_sha:\n", HEADER)
        self.assertIn("        required: true\n        type: string\n", HEADER)
        self.assertIn("  pull_request:\n    branches: [main]\n", HEADER)
        self.assertIn("      - .github/workflows/linux-paired-nss-live.yml\n", HEADER)
        self.assertTrue(HEADER.endswith("permissions:\n  contents: read\n  actions: read\n"))
        self.assertEqual(re.findall(r"^  ([\w-]+):$", JOBS, re.M), ["contract", "live"])
        for job in (PR, LIVE):
            for guard in ("github.repository == 'Dytschgo/arxcovo'",
                          "github.event.repository.visibility == 'public'",
                          "github.event.repository.private == false", "github.event.repository.fork == false"):
                self.assertIn(guard, job.split("    runs-on:")[0])
            self.assertEqual(re.findall(r" +uses: (.+)", job),
                             ["actions/checkout@11d5960a326750d5838078e36cf38b85af677262"])
            self.assertIn("ref: ${{ github.sha }}\n          fetch-depth: 1\n          persist-credentials: false", job)
            self.assertIn("    runs-on: ubuntu-latest\n", job)
        for forbidden in ("sudo", "self-hosted", "secrets.", "continue-on-error", "||", "pull_request_target"):
            self.assertNotIn(forbidden, WORKFLOW)

    def test_pr_is_same_repo_and_executes_only_tests_and_read_check(self):
        for guard in ("github.event_name == 'pull_request'", "github.base_ref == 'main'",
                      "github.head_ref == 'test/linux-paired-nss-live'",
                      "github.event.pull_request.base.repo.full_name == github.repository",
                      "github.event.pull_request.head.repo.full_name == github.repository"):
            self.assertIn(guard, PR)
        self.assertEqual(re.findall(r" +run: (.+)", PR), [
            "/usr/bin/python3 -I -B -m unittest discover -s tools/ci/paired_nss -p 'test_*.py' -v",
            "/usr/bin/python3 -I -B -S tools/ci/paired_nss/live_dispatch.py"])
        self.assertNotIn("live.py", PR)
        self.assertIn("ARX_BASE_SHA: ${{ github.event.pull_request.base.sha }}", PR)
        for job in (PR, LIVE):
            self.assertEqual(job.count("github.token"), 1)
            self.assertIn("\n        env:\n          GH_TOKEN: ${{ github.token }}", job.rsplit("      - name:", 1)[1])

    def test_owner_only_first_attempt_and_single_clock(self):
        for guard in ("github.event_name == 'workflow_dispatch'", "github.actor == 'Dytschgo'",
                      "github.triggering_actor == 'Dytschgo'", "github.ref == 'refs/heads/main'",
                      "github.run_attempt == 1", "github.sha == inputs.expected_sha",
                      "github.workflow_sha == inputs.expected_sha", "group: paired-nss-live-${{ github.sha }}",
                      "cancel-in-progress: false", "timeout-minutes: 15",
                      "ARX_EXPECTED_SHA: ${{ inputs.expected_sha }}"):
            self.assertIn(guard, LIVE)
        self.assertEqual(re.findall(r" +run: (.+)", LIVE),
                         ["|", "/usr/bin/python3 -I -B -S tools/ci/paired_nss/live.py"])
        self.assertLess(LIVE.index("time.monotonic_ns()"), LIVE.index("uses: actions/checkout"))
        self.assertLess(LIVE.index("uses: actions/checkout"), LIVE.index("paired_nss/live.py"))

    def test_precheckout_program_refuses_nonliteral_sha_or_loader_override(self):
        body = LIVE.split("<<'PY'\n")[1].split("\n          PY")[0]
        code = compile(textwrap.dedent(body), "<workflow>", "exec")
        sha = "ab" * 20
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "env"
            env = dict(GITHUB_SHA=sha, GITHUB_WORKFLOW_SHA=sha, ARX_EXPECTED_SHA=sha, GITHUB_ENV=str(out))
            for key, value in (("GITHUB_SHA", "0" * 40), ("GITHUB_WORKFLOW_SHA", "0" * 40),
                               ("ARX_EXPECTED_SHA", sha.upper()), ("ARX_EXPECTED_SHA", sha + "\n"),
                               ("ARX_EXPECTED_SHA", sha[:7]), ("GLIBC_TUNABLES", ""), ("ld_AUDIT", ""), ("DYLD_LIBRARY_PATH", "x")):
                with patch.dict(os.environ, env | {key: value}, clear=True), self.assertRaises(SystemExit):
                    exec(code, {})
                self.assertFalse(out.exists())
            with patch.dict(os.environ, env, clear=True), patch.object(time, "monotonic_ns", return_value=41):
                exec(code, {})
            self.assertEqual(out.read_text("ascii"), "ARX_HOSTED_START_NS=41\n")
