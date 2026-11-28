"""Deterministic unit tests for preflight-host-onboarding.py (no host mutation)."""
import importlib.util
import io
import json
import pathlib
import sys
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("preflight", ROOT / "preflight-host-onboarding.py")
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)


def acct(uid=1001, shell="/bin/sh", home="/var/lib/arxcovo-build", groups=(), primary="arxcovo"):
    return {"uid": uid, "shell": shell, "home": home, "groups": list(groups), "primary_group": primary}


def finfo(exists=True, symlink=False, is_dir=False, is_file=True, mode=0o755, owner="root", group="root", acl=False):
    return {"exists": exists, "is_symlink": symlink, "is_dir": is_dir, "is_file": is_file,
            "mode": mode, "owner": owner, "group": group, "has_acl": acl}


def dinfo(mode=0o755, owner="root", group="root", acl=False, symlink=False):
    return {"exists": True, "is_symlink": symlink, "is_dir": True, "is_file": False,
            "mode": mode, "owner": owner, "group": group, "has_acl": acl}


class FakeProbe:
    def __init__(self, platform_name="linux", arch="x86_64", systemd="systemd 255 (255.4-1ubuntu8.19)",
                 launchctl=True, files=None, accounts=None, groups=None, cidrs=None, reachable=True):
        self._p, self._a, self._s, self._l = platform_name, arch, systemd, launchctl
        self.files = files or {}
        self.accounts = accounts or {}
        self.groups = set(groups or [])
        self.cidrs = cidrs or []
        self.reachable = reachable

    def platform_name(self): return self._p
    def arch(self): return self._a
    def systemd_version_text(self): return self._s
    def launchctl_present(self): return self._l
    def file_info(self, path): return self.files.get(path, {"exists": False})
    def account(self, name): return self.accounts.get(name)
    def group_exists(self, name): return name in self.groups
    def interface_cidrs(self): return list(self.cidrs)
    def dir_reachable(self, path): return self.reachable


def run(argv, probe):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = P.main(argv, probe=probe)
    return code, buf.getvalue()


class SystemdTests(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(P.systemd_status("systemd 253 (253)")[0], P.FAIL)
        self.assertEqual(P.systemd_status("systemd 254 (254)")[0], P.PASS)
        self.assertEqual(P.systemd_status("systemd 255 (255.4-1ubuntu8.19)")[0], P.PASS)
        self.assertEqual(P.parse_systemd_major("systemd 255 (255.4-1ubuntu8.19)"), 255)
        self.assertEqual(P.systemd_status(None)[0], P.FAIL)
        self.assertEqual(P.systemd_status("")[0], P.FAIL)
        self.assertIsNone(P.parse_systemd_major("no version here"))


class AccountTests(unittest.TestCase):
    def test_system_uid(self):
        c = P.check_account("arxcovo", acct(uid=999), platform_name="linux", kind="build")
        self.assertEqual(c.status, P.FAIL)

    def test_nologin_and_false(self):
        for shell in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin", ""):
            c = P.check_account("arxcovo", acct(shell=shell), platform_name="linux", kind="build")
            self.assertEqual(c.status, P.FAIL, shell)
        self.assertTrue(P.is_login_shell("/bin/sh"))
        self.assertFalse(P.is_login_shell("/usr/sbin/nologin"))

    def test_build_admin_groups(self):
        for g in ("sudo", "wheel", "admin"):
            c = P.check_account("arxcovo", acct(groups=[g]), platform_name="linux", kind="build")
            self.assertEqual(c.status, P.FAIL, g)

    def test_build_home_home(self):
        c = P.check_account("arxcovo", acct(home="/home/arxcovo"), platform_name="linux", kind="build")
        self.assertEqual(c.status, P.FAIL)
        c2 = P.check_account("arxcovo", acct(home="/home/arxcovo"), platform_name="macos", kind="build")
        self.assertEqual(c2.status, P.PASS)  # /home rule is Linux-only per docs

    def test_valid_build(self):
        self.assertEqual(P.check_account("arxcovo", acct(), platform_name="linux", kind="build").status, P.PASS)

    def test_missing_account(self):
        self.assertEqual(P.check_account("nope", None, platform_name="linux", kind="build").status, P.FAIL)

    def test_daemon_rules(self):
        ok = P.check_account("arxd-cluster", acct(primary="arxd-cluster"), platform_name="linux", kind="daemon")
        self.assertEqual(ok.status, P.PASS)
        bad = P.check_account("arxd-cluster", acct(primary="users", groups=["sudo"]), platform_name="linux", kind="daemon")
        self.assertEqual(bad.status, P.FAIL)

    def test_operator_and_client_control(self):
        op = P.check_account("arxd-operator", acct(groups=["arxd-control"]), platform_name="linux", kind="operator")
        self.assertEqual(op.status, P.PASS)
        op2 = P.check_account("arxd-operator", acct(groups=[]), platform_name="linux", kind="operator")
        self.assertEqual(op2.status, P.FAIL)
        cl = P.check_account("alice", acct(groups=["arxd-control"]), platform_name="linux", kind="client")
        self.assertEqual(cl.status, P.FAIL)


class DirFileTests(unittest.TestCase):
    def test_control_setgid(self):
        good = P.check_dir("/var/lib/arxcovo-cluster/control", dinfo(mode=0o2710, owner="arxd-cluster", group="arxd-control"),
                           expected_mode=0o2710, expected_owner="arxd-cluster", expected_group="arxd-control")
        self.assertEqual(good.status, P.PASS)
        bad = P.check_dir("/var/lib/arxcovo-cluster/control", dinfo(mode=0o710, owner="arxd-cluster", group="arxd-control"),
                          expected_mode=0o2710, expected_owner="arxd-cluster", expected_group="arxd-control")
        self.assertEqual(bad.status, P.FAIL)
        self.assertIn("setgid", bad.detail)

    def test_symlink_and_acl(self):
        self.assertEqual(P.check_dir("/x", dinfo(symlink=True), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_dir("/x", dinfo(acl=True), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_file("/x", finfo(symlink=True), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_file("/x", finfo(acl=True), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)

    def test_wrong_mode_owner(self):
        self.assertEqual(P.check_dir("/x", dinfo(mode=0o777), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_file("/x", finfo(mode=0o600), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_file("/x", finfo(owner="alice"), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)

    def test_missing(self):
        self.assertEqual(P.check_dir("/x", {"exists": False}, expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)
        self.assertEqual(P.check_file("/x", None, expected_mode=0o755, expected_owner="root", expected_group="root").status, P.FAIL)

    def test_overlap(self):
        self.assertTrue(P.paths_overlap("/etc/arxcovo", "/etc/arxcovo/cluster"))
        self.assertTrue(P.paths_overlap("/etc/arxcovo-cluster", "/etc/arxcovo-cluster"))
        self.assertFalse(P.paths_overlap("/etc/arxcovo-cluster", "/etc/arxcovo"))
        self.assertFalse(P.paths_overlap("/var/lib/arxcovo-cluster/workspace", "/var/lib/arxcovo"))


class SocketTests(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(P.validate_owner_socket("/var/lib/arxcovo-cluster/control/owner.sock")[0])

    def test_too_long(self):
        self.assertFalse(P.validate_owner_socket("/" + "a" * 120 + "/owner.sock")[0])

    def test_bad_chars(self):
        self.assertFalse(P.validate_owner_socket("/var/lib/x/owner sock")[0])
        self.assertFalse(P.validate_owner_socket("/var/lib/x/owner$sock")[0])

    def test_directly_under_root(self):
        self.assertFalse(P.validate_owner_socket("/owner.sock")[0])

    def test_exactly_100_bytes(self):
        ok, _ = P.validate_owner_socket("/" + "a" * 88 + "/owner.sock")
        self.assertEqual(len(("/" + "a" * 88 + "/owner.sock").encode()), 100)
        self.assertTrue(ok)


class NetworkTests(unittest.TestCase):
    def test_private_classification(self):
        # synthetic RFC1918 unit fixtures
        self.assertTrue(P.is_private_ip("10.200.0.10"))
        self.assertTrue(P.is_private_ip("192.168.50.10"))
        self.assertTrue(P.is_private_ip("172.16.5.4"))
        self.assertTrue(P.is_private_ip("100.64.1.2"))
        self.assertTrue(P.is_private_ip("fd00::1"))
        self.assertFalse(P.is_private_ip("198.51.100.10"))  # RFC5737 TEST-NET-2, not private
        self.assertFalse(P.is_private_ip("8.8.8.8"))
        self.assertFalse(P.is_private_ip("127.0.0.1"))
        self.assertFalse(P.is_private_ip("not-an-ip"))

    def test_tailscale_32_trap(self):
        status, _ = P.issuer_in_subnet("10.200.0.20", ["100.64.1.2/32", "10.200.0.10/32"])
        self.assertEqual(status, P.FAIL)

    def test_lan_subnet_pass(self):
        status, _ = P.issuer_in_subnet("10.200.0.20", ["10.200.0.10/24"])
        self.assertEqual(status, P.PASS)

    def test_outside_subnet(self):
        status, _ = P.issuer_in_subnet("10.200.1.20", ["10.200.0.10/24"])
        self.assertEqual(status, P.FAIL)


class MacTests(unittest.TestCase):
    def test_cluster_refused(self):
        probe = FakeProbe(platform_name="macos", arch="arm64")
        code, out = run(["--platform", "macos", "--mode", "cluster"], probe)
        self.assertEqual(code, 1)
        self.assertIn("Linux-only", out)
        self.assertIn("FAIL cluster-mode", out)

    def test_macos_plist_binary(self):
        files = {
            P.MAC_SUPPORT: dinfo(mode=0o755, owner="root", group="wheel"),
            P.MAC_BINARY: finfo(mode=0o755, owner="root", group="wheel"),
            P.MAC_PLIST: finfo(mode=0o644, owner="root", group="wheel"),
        }
        accounts = {"arxcovo": acct(home="/Users/arxcovo")}
        probe = FakeProbe(platform_name="macos", arch="arm64", files=files, accounts=accounts)
        code, out = run(["--platform", "macos", "--mode", "basic"], probe)
        self.assertEqual(code, 0, out)
        bad = dict(files); bad[P.MAC_PLIST] = finfo(mode=0o600, owner="root", group="wheel")
        probe2 = FakeProbe(platform_name="macos", arch="arm64", files=bad, accounts=accounts)
        code2, _ = run(["--platform", "macos", "--mode", "basic"], probe2)
        self.assertEqual(code2, 1)


class LinuxFullTests(unittest.TestCase):
    def _probe(self, **kw):
        files = {P.LINUX_BINARY: finfo(mode=0o755, owner="root", group="root")}
        accounts = {"arxcovo": acct()}
        return FakeProbe(files=files, accounts=accounts, **kw)

    def test_basic_pass_and_warn_exit_zero(self):
        code, out = run(["--platform", "linux", "--mode", "basic"], self._probe())
        self.assertEqual(code, 0, out)  # WARN for missing client does not fail
        self.assertIn("WARN account:client", out)

    def test_missing_binary_fails(self):
        probe = FakeProbe(files={}, accounts={"arxcovo": acct()})
        code, _ = run(["--platform", "linux"], probe)
        self.assertEqual(code, 1)

    def test_cluster_pass(self):
        files = {P.LINUX_BINARY: finfo(mode=0o755, owner="root", group="root"),
                 P.CLUSTER_ETC: dinfo(0o755, "root", "root"), P.CLUSTER_LIB: dinfo(0o755, "root", "root"),
                 f"{P.CLUSTER_LIB}/control": dinfo(0o2710, "arxd-cluster", "arxd-control")}
        for s in P.CLUSTER_PRIVATE:
            files[f"{P.CLUSTER_LIB}/{s}"] = dinfo(0o700, "arxd-cluster", "arxd-cluster")
        accounts = {"arxcovo": acct(), "client1": acct(primary="client1"),
                    "arxd-cluster": acct(primary="arxd-cluster"), "arxd-operator": acct(groups=["arxd-control"], primary="arxd-operator")}
        probe = FakeProbe(files=files, accounts=accounts, groups=["arxd-control"], cidrs=["10.200.0.10/24"])
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", "/var/lib/arxcovo-cluster/control/owner.sock",
                         "--peer-ip", "10.200.0.10", "--issuer-ip", "10.200.0.20", "--role", "joiner"], probe)
        self.assertEqual(code, 0, out)


class JsonAndDryRunTests(unittest.TestCase):
    def test_json_schema(self):
        probe = FakeProbe(files={P.LINUX_BINARY: finfo()}, accounts={"arxcovo": acct()})
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = P.main(["--platform", "linux", "--json"], probe=probe)
        data = json.loads(buf.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(set(data), {"platform", "mode", "role", "dry_run_host", "ok", "summary", "checks"})
        self.assertEqual(data["summary"]["fail"], 0)
        for c in data["checks"]:
            self.assertEqual(set(c), {"name", "status", "detail", "remediation"})
            self.assertIn(c["status"], ("PASS", "WARN", "FAIL"))

    def test_json_fail_exit(self):
        probe = FakeProbe(files={}, accounts={})
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = P.main(["--platform", "linux", "--json"], probe=probe)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(buf.getvalue())["ok"])

    def test_dry_run_linux(self):
        probe = FakeProbe()
        code, out = run(["--platform", "linux", "--dry-run-host"], probe)
        self.assertEqual(code, 0, out)
        self.assertNotIn("arxcovo", out.split("summary")[0].replace("fixed Arxcovo path", ""))  # no usernames

    def test_dry_run_macos(self):
        probe = FakeProbe(platform_name="macos", arch="arm64")
        code, out = run(["--platform", "macos", "--dry-run-host"], probe)
        self.assertEqual(code, 0, out)

    def test_dry_run_systemd_old_fails(self):
        probe = FakeProbe(systemd="systemd 253 (253)")
        code, _ = run(["--platform", "linux", "--dry-run-host"], probe)
        self.assertEqual(code, 1)

    def test_no_sudo_invocation_in_source(self):
        text = (ROOT / "preflight-host-onboarding.py").read_text(encoding="utf-8")
        self.assertNotIn('["sudo"', text)
        self.assertNotIn("launchctl print system", text)


if __name__ == "__main__":
    unittest.main()
