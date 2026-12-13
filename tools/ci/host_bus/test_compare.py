"""Only synthetic process results. Never access a host account or bus here."""

import io
import subprocess
import sys
import types
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from unittest.mock import patch

import compare


ROW = f"test {compare.TEST} ... ok\n".encode()


def result(code=0, row=ROW, stages=compare.STAGES):
    return subprocess.CompletedProcess([], code, row, b"\n".join(stages) + b"\nprivate text\n")


class HostComparison(unittest.TestCase):
    def test_success_requires_one_exact_test_and_ordered_completion(self):
        self.assertEqual(compare.outcome(result()), "BUS_DISCOVERY_PASS")
        for bad in (result(row=b"running 0 tests"), result(row=ROW * 2),
                    result(stages=compare.STAGES[:-1]), result(stages=compare.STAGES[::-1]),
                    result(stages=compare.STAGES * 2)):
            self.assertEqual(compare.outcome(bad), "BUS_RESULT_INCOMPLETE")

    def test_failure_reports_only_the_last_ordered_stage(self):
        for end, label in enumerate(("BUS_SOCKET_FAILED", "BUS_AUTH_HELLO_FAILED",
                                     "BUS_IDENTITY_FAILED"), 1):
            self.assertEqual(compare.outcome(result(101, b"private", compare.STAGES[:end])), label)
        for stages in ((), compare.STAGES, (b"BUS_IDENTITY",)):
            self.assertEqual(compare.outcome(result(101, stages=stages)), "BUS_HARNESS_FAILED")

    def test_independent_nss_failure_and_bus_timeout_are_fatal(self):
        for process, nss, label in (
            (result(), False, "BUS_DISCOVERY_PASS\nHOST_NSS_FAILED"),
            (subprocess.TimeoutExpired("private", 1), True, "BUS_TIMEOUT\nHOST_NSS_PASS"),
        ):
            out = io.StringIO()
            with (patch.object(sys, "platform", "linux"),
                  patch.object(sys, "argv", ["compare.py", "private"]),
                  patch.object(compare.os, "getuid", return_value=1, create=True),
                  patch.object(compare.os, "geteuid", return_value=1, create=True),
                  patch.object(compare, "harness", return_value="unused"),
                  patch.object(subprocess, "run", side_effect=[process]),
                  patch.object(compare, "account", return_value=nss), redirect_stdout(out)):
                self.assertEqual(compare.main(), 1)
            self.assertEqual(out.getvalue().strip(), label)


NAME, UID, PRIMARY = "private-login", 1001, 1001


def host(groups=(PRIMARY, 4, 118), listed=(PRIMARY, 4, 118), uid=UID, by_name_uid=UID,
         by_name_gid=PRIMARY, entries=None):
    """Synthetic pwd, grp and os account calls; nothing here reads the real host."""
    entries = {PRIMARY: (PRIMARY, ()), 4: (4, (NAME,)), 118: (118, ("other", NAME)),
               999: (999, ("other",))} if entries is None else entries

    def getgrgid(gid):
        if gid not in entries:
            raise KeyError("private")
        gr_gid, members = entries[gid]
        return types.SimpleNamespace(gr_gid=gr_gid, gr_mem=list(members))

    def getpwnam(name):
        if name != NAME:
            raise KeyError("private")
        return types.SimpleNamespace(pw_name=NAME, pw_uid=by_name_uid, pw_gid=by_name_gid)

    def getgrouplist(name, group):
        if name != NAME or group != PRIMARY:
            raise OSError("private")
        return list(listed)

    pwd = types.SimpleNamespace(
        getpwuid=lambda value: types.SimpleNamespace(pw_name=NAME, pw_uid=UID, pw_gid=PRIMARY),
        getpwnam=getpwnam)
    stack = ExitStack()
    stack.enter_context(patch.dict(sys.modules, {
        "pwd": pwd, "grp": types.SimpleNamespace(getgrgid=getgrgid)}))
    for attr, value in (("getuid", lambda: uid), ("geteuid", lambda: uid),
                        ("getgroups", lambda: list(groups)), ("getgrouplist", getgrouplist)):
        stack.enter_context(patch.object(compare.os, attr, value, create=True))
    return stack


class SupplementaryGroups(unittest.TestCase):
    def account(self, **fake):
        with host(**fake):
            return compare.account()

    def test_enumeration_must_return_every_known_supplementary_group(self):
        self.assertTrue(self.account())
        self.assertTrue(self.account(listed=(4, PRIMARY, 118, 4, 50)))
        self.assertTrue(self.account(groups=(4,), listed=(PRIMARY, 4)))
        for listed in ((PRIMARY,), (PRIMARY, 4), (PRIMARY, 118), (4, 118), ()):
            self.assertFalse(self.account(listed=listed), listed)

    def test_without_an_independently_known_extra_group_coverage_fails(self):
        # The kernel set holds only the primary group, an extra group that does
        # not name this login, or a group with no database entry.
        for groups in ((), (PRIMARY,), (PRIMARY, 999), (PRIMARY, 77), (PRIMARY, 77, 999)):
            self.assertFalse(self.account(groups=groups), groups)
            self.assertFalse(self.account(groups=groups, listed=(PRIMARY, 4, 77, 118, 999)))

    def test_kernel_only_group_is_ignored_but_known_ones_still_count(self):
        self.assertTrue(self.account(groups=(PRIMARY, 4, 77), listed=(PRIMARY, 4)))
        self.assertFalse(self.account(groups=(PRIMARY, 4, 77), listed=(PRIMARY, 77)))

    def test_identity_mismatches_fail(self):
        base = {PRIMARY: (PRIMARY, ()), 4: (4, (NAME,)), 118: (118, (NAME,))}
        for fake in ({"uid": UID + 1}, {"by_name_uid": UID + 1}, {"by_name_gid": PRIMARY + 1},
                     {"entries": {**base, PRIMARY: (PRIMARY + 1, ())}},
                     {"entries": {**base, 118: (119, (NAME,))}}):
            self.assertFalse(self.account(**fake), fake)

    def test_main_reports_only_fixed_labels_for_the_synthetic_account(self):
        for fake, label in (({}, "HOST_NSS_PASS"), ({"listed": (PRIMARY,)}, "HOST_NSS_FAILED"),
                            ({"groups": (PRIMARY,)}, "HOST_NSS_FAILED")):
            out, err = io.StringIO(), io.StringIO()
            with (host(**fake), patch.object(sys, "platform", "linux"),
                  patch.object(sys, "argv", ["compare.py", "private"]),
                  patch.object(compare, "harness", return_value="unused"),
                  patch.object(subprocess, "run", return_value=result()),
                  redirect_stdout(out), redirect_stderr(err)):
                self.assertEqual(compare.main(), 0 if label == "HOST_NSS_PASS" else 1)
            self.assertEqual(out.getvalue(), f"BUS_DISCOVERY_PASS\n{label}\n")
            self.assertEqual(err.getvalue(), "")
