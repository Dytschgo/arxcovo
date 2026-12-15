"""Offline checks of the privileged B1 refusal harness: its disposable-runner
guards, its case table and its namespace predicate. No case runs here."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402

RUNNER = {
    "CI": "true",
    "GITHUB_ACTIONS": "true",
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "Linux",
    "RUNNER_ARCH": "X64",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo",
    "GITHUB_JOB": "rust",
    "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/ci.yml@refs/pull/1/merge",
    "GITHUB_RUN_ID": "123456",
    "ImageOS": "ubuntu24",
}
PRIVATE = "25 1 8:1 / / rw,relatime - ext4 /dev/root rw\n"
SHARED = "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"


class Guards(unittest.TestCase):
    def test_the_disposable_runner_passes(self):
        self.assertEqual(harness.guard_problems(RUNNER, 0, PRIVATE), [])
        self.assertEqual(harness.guard_problems(RUNNER, 0, None), [])

    def test_every_missing_guard_refuses(self):
        for key in RUNNER:
            env = dict(RUNNER)
            del env[key]
            self.assertTrue(harness.guard_problems(env, 0, None), key)

    def test_every_spoofed_guard_refuses(self):
        spoofs = {
            "CI": "1", "GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "self-hosted",
            "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64", "GITHUB_REPOSITORY": "someone/arxcovo",
            "GITHUB_JOB": "lint", "ImageOS": "ubuntu22", "GITHUB_RUN_ID": "abc",
            "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/other.yml@refs/heads/main",
        }
        for key, value in spoofs.items():
            env = dict(RUNNER, **{key: value})
            self.assertTrue(harness.guard_problems(env, 0, None), key)
        forked = dict(RUNNER, GITHUB_WORKFLOW_REF="someone/arxcovo/.github/workflows/ci.yml@refs/heads/x")
        self.assertTrue(harness.guard_problems(forked, 0, None))

    def test_non_root_secrets_and_shared_propagation_refuse(self):
        self.assertTrue(harness.guard_problems(RUNNER, 1000, None))
        for key in ("GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "MY_SECRET", "DB_PASSWORD"):
            self.assertTrue(harness.guard_problems(dict(RUNNER, **{key: "x"}), 0, None), key)
        self.assertTrue(harness.guard_problems(RUNNER, 0, SHARED))
        self.assertTrue(harness.guard_problems(RUNNER, 0, "25 1 8:1 / / rw master:3 - ext4 x rw\n"))
        self.assertTrue(harness.guard_problems(RUNNER, 0, ""), "no root entry")

    def test_seccomp_mode_is_exact(self):
        self.assertEqual(harness.seccomp_mode("Name:\tx\nSeccomp:\t0\n"), "0")
        self.assertEqual(harness.seccomp_mode("Seccomp:\t2\n"), "2")
        self.assertIsNone(harness.seccomp_mode("Name:\tx\n"))
        self.assertIsNone(harness.seccomp_mode("Seccomp:\t0\nSeccomp:\t2\n"))


class Cases(unittest.TestCase):
    def test_every_case_refuses_and_exactly_one_positive_control_reaches_the_wire(self):
        names = [case[0] for case in harness.CASES]
        self.assertEqual(len(names), len(set(names)))
        control = [case for case in harness.CASES if case[0].startswith("positive control")]
        self.assertEqual(len(control), 1)
        _, profile, receiver, relay, hello = control[0]
        self.assertEqual((profile.bound, profile.nnp, profile.filtered), (harness.B1_START, True, True))
        self.assertEqual((profile.ids, profile.gids), ((0, 0, 0), (0, 0, 0)))
        self.assertEqual((receiver, relay, hello), (harness.CLOSE_AFTER_HELLO, False, True))
        self.assertEqual(harness.BODY_REFUSED, 7)

    def test_each_broken_profile_differs_from_the_control_in_exactly_one_way(self):
        base = harness.Profile()
        fields = ("bound", "nnp", "filtered", "ids", "gids")
        for name, profile, _, _, hello in harness.CASES:
            changed = [f for f in fields if getattr(profile, f) != getattr(base, f)]
            self.assertLessEqual(len(changed), 1, name)
            if changed:
                self.assertFalse(hello, f"{name} must refuse before record 1")

    def test_the_d2_3_refusals_present_are_covered(self):
        names = " ".join(case[0] for case in harness.CASES)
        for needle in ("missing CAP_SETPCAP", "extra capability", "bad saved UID", "bad GIDs",
                       "no registration socket", "garbage record 2", "not the parent",
                       "no NoNewPrivs", "no inherited filter"):
            self.assertIn(needle, names)

    def test_the_socket_path_is_the_installed_one(self):
        self.assertEqual(harness.LAUNCH_SOCKET, "/run/arxcovo/installed/registration/launch.sock")
        self.assertEqual(harness.ARGV, ["arxcovo-b1", "--unit-abi=d2-2"])


if __name__ == "__main__":
    unittest.main()
