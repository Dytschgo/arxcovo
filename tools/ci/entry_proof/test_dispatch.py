"""The single-dispatch guard and the live failure labels, offline."""

import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dispatch  # noqa: E402
import live  # noqa: E402
import pinned  # noqa: E402
import protocol  # noqa: E402
import size  # noqa: E402

SHA = "1f" * 20
ENV = {
    "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo", "GITHUB_REPOSITORY_OWNER": "Dytschgo",
    "GITHUB_ACTOR": "Dytschgo", "GITHUB_TRIGGERING_ACTOR": "Dytschgo", "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/linux-entry-proof-live.yml@refs/heads/main",
    "ARX_VISIBILITY": "public", "ARX_PRIVATE": "false", "ARX_FORK": "false",
    "ARX_EXPECTED_SHA": SHA, "GITHUB_SHA": SHA, "GITHUB_WORKFLOW_SHA": SHA, "GITHUB_RUN_ID": "77",
}


def run_record(**fields):
    return {"id": 77, "run_attempt": 1, "event": "workflow_dispatch", "head_branch": "main",
            "head_sha": SHA, "actor": {"login": "Dytschgo"},
            "repository": {"full_name": "Dytschgo/arxcovo", "private": False}} | fields


class Context(unittest.TestCase):
    def test_exact_context_returns_the_sha(self):
        with patch.dict(os.environ, ENV, clear=True):
            self.assertEqual(dispatch.context(), SHA)

    def test_every_field_is_required(self):
        changes = [(k, None) for k in ENV] + [
            ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REPOSITORY", "someone/arxcovo"), ("GITHUB_ACTOR", "someone"),
            ("GITHUB_TRIGGERING_ACTOR", "someone"), ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_REF", "refs/heads/feature"), ("ARX_VISIBILITY", "private"), ("ARX_PRIVATE", "true"),
            ("ARX_FORK", "true"), ("GITHUB_WORKFLOW_SHA", "2f" * 20), ("GITHUB_SHA", "2f" * 20),
            ("ARX_EXPECTED_SHA", SHA.upper()), ("ARX_EXPECTED_SHA", SHA[:12]), ("GITHUB_RUN_ID", "0"),
            ("GITHUB_WORKFLOW_REF",
             "Dytschgo/arxcovo/.github/workflows/linux-paired-nss-live.yml@refs/heads/main"),
            ("GLIBC_TUNABLES", ""),
        ]
        for key, value in changes:
            env = dict(ENV)
            if value is None:
                del env[key]
            else:
                env[key] = value
            with self.subTest(key=key, value=value), patch.dict(os.environ, env, clear=True):
                with self.assertRaises(ValueError):
                    dispatch.context()

    def test_history_names_only_this_workflow(self):
        self.assertEqual(dispatch.history(SHA), "actions/workflows/linux-entry-proof-live.yml/runs"
                         f"?event=workflow_dispatch&head_sha={SHA}&per_page=2")
        with self.assertRaises(ValueError):
            dispatch.history("main")


class Confirm(unittest.TestCase):
    def confirm(self, runs, head=None):
        head = head or {"ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA}}
        calls = []

        def get(path, deadline, *, token):
            calls.append(path)
            return head if path == "git/ref/heads/main" else runs

        with patch.dict(os.environ, ENV, clear=True), patch.object(pinned.live_dispatch, "_get", get):
            dispatch.confirm(0, token="t")
        return calls

    def test_single_dispatch_on_main_passes(self):
        calls = self.confirm({"total_count": 1, "workflow_runs": [run_record()]})
        self.assertEqual(calls, [dispatch.history(SHA), "git/ref/heads/main"])

    def test_second_dispatch_or_rerun_refuses(self):
        for runs in ({"total_count": 2, "workflow_runs": [run_record(), run_record(id=78)]},
                     {"total_count": 1, "workflow_runs": [run_record(id=78)]},
                     {"total_count": 1, "workflow_runs": [run_record(run_attempt=2)]},
                     {"total_count": 1, "workflow_runs": [run_record(head_branch="other")]},
                     {"total_count": 1, "workflow_runs": [run_record(actor={"login": "x"})]},
                     {"total_count": 1, "workflow_runs": [run_record(
                         repository={"full_name": "Dytschgo/arxcovo", "private": True})]},
                     {"total_count": 0, "workflow_runs": []}):
            with self.subTest(runs=runs), self.assertRaises(ValueError):
                self.confirm(runs)

    def test_main_moved_refuses(self):
        with self.assertRaises(ValueError):
            self.confirm({"total_count": 1, "workflow_runs": [run_record()]},
                         head={"ref": "refs/heads/main", "object": {"type": "commit", "sha": "2f" * 20}})

    def test_frozen_client_is_reused(self):
        self.assertIs(dispatch.take_token, pinned.live_dispatch.take_token)
        self.assertIs(dispatch.ReadError, pinned.live_dispatch.ReadError)
        self.assertEqual(dispatch.REPO, "Dytschgo/arxcovo")


class Labels(unittest.TestCase):
    def test_fixed_labels_pass_through(self):
        self.assertEqual(live.failure(protocol.ProofError("lifecycle crash role1-killed")),
                         "lifecycle crash role1-killed")
        self.assertEqual(live.failure(ValueError("entry build refused phase=audit")),
                         "entry build refused phase=audit")
        self.assertEqual(live.failure(TimeoutError("entry build deadline phase=stage2-arxd")),
                         "entry build deadline phase=stage2-arxd")
        self.assertEqual(live.failure(TimeoutError()), "deadline")
        for label in (live.failure, size.failure):
            self.assertEqual(label(ValueError("entry proof executables over bound")),
                             "entry proof executables over bound")
        self.assertEqual(live.failure(pinned.live_dispatch.ReadError("history", 22, "403")),
                         "history curl=22 http=403")

    def test_foreign_text_becomes_a_source_location(self):
        def boom():
            raise ValueError("/home/runner/secret path\nFAIL injected")
        try:
            boom()
        except ValueError as error:
            label = live.failure(error)
        self.assertNotIn("secret", label)
        self.assertNotIn("injected", label)
        self.assertEqual(label, "entry")
        try:
            dispatch.history("not a sha")
        except ValueError as error:
            self.assertRegex(live.failure(error), r"^dispatch:\d+(,dispatch:\d+)*$")


if __name__ == "__main__":
    unittest.main()
