"""Deterministic unit tests for preflight-host-onboarding.py (no host mutation)."""
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("preflight", ROOT / "preflight-host-onboarding.py")
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)


_OWNER_UID = {"root": 0, "arxd-cluster": 1003, "arxd-control": 1005, "wheel": 0}
_OWNER_GID = {"root": 0, "wheel": 0, "arxd-cluster": 1003, "arxd-control": 1005}


def acct(uid=1001, shell="/bin/sh", home="/var/lib/arxcovo-build", groups=(), primary="arxcovo",
         gid=None, group_gids=(), groups_known=True, name=None, local=True):
    d = {"uid": uid, "gid": uid if gid is None else gid, "shell": shell, "home": home,
         "groups": list(groups), "group_gids": list(group_gids), "groups_known": groups_known,
         "primary_group": primary, "local": local}
    if name:
        d["name"] = name
    return d


def finfo(exists=True, symlink=False, is_dir=False, is_file=True, mode=0o755, owner="root", group="root", acl=False,
          acl_state=None, nlink=1, dev=None, ino=None, content=None, ancestors_safe=True):
    d = {"exists": exists, "is_symlink": symlink, "is_dir": is_dir, "is_file": is_file,
         "mode": mode, "owner": owner, "group": group, "has_acl": acl, "nlink": nlink,
         "uid": _OWNER_UID.get(owner, 1001), "gid": _OWNER_GID.get(group, 1001), "local_fs": True,
         "ancestors_safe": ancestors_safe}
    if acl_state is not None:
        d["acl_state"] = acl_state
    if dev is not None:
        d["dev"] = dev
    if ino is not None:
        d["ino"] = ino
    if content is not None:
        d["content"] = content
    return d


def dinfo(mode=0o755, owner="root", group="root", acl=False, symlink=False, acl_state=None, dev=None, ino=None):
    d = {"exists": True, "is_symlink": symlink, "is_dir": True, "is_file": False,
         "mode": mode, "owner": owner, "group": group, "has_acl": acl,
         "uid": _OWNER_UID.get(owner, 1001), "gid": _OWNER_GID.get(group, 1001)}
    if acl_state is not None:
        d["acl_state"] = acl_state
    if dev is not None:
        d["dev"] = dev
    if ino is not None:
        d["ino"] = ino
    return d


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
    _DEFAULT_DIRS = {"/", "/etc", "/var", "/var/lib", "/usr", "/usr/local", "/usr/local/libexec",
                     "/run", "/Library", "/Library/Application Support", "/Library/LaunchDaemons"}

    def file_info(self, path):
        if path in self.files:
            return dict(self.files[path])
        if path in self._DEFAULT_DIRS:
            return dinfo(0o755, "root", "root")
        return {"exists": False}
    def file_info_metadata(self, path):
        info = dict(self.files.get(path, {"exists": False}))
        info.pop("content", None)
        return info
    def artifact_info(self, path):
        info = dict(self.files.get(path, {"exists": False}))
        content = info.pop("content", None)
        if isinstance(content, str):
            content = content.encode()
        return info, content
    def account(self, name): return self.accounts.get(name)
    def group_exists(self, name): return name in self.groups
    def group_gid(self, name): return 1005 if name == "arxd-control" else None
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
        for g in ("sudo", "wheel"):
            c = P.check_account("arxcovo", acct(groups=[g]), platform_name="linux", kind="build")
            self.assertEqual(c.status, P.FAIL, g)
        # Linux group merely named admin is not banned; macOS admin (GID 80) is
        self.assertEqual(P.check_account("arxcovo", acct(groups=["admin"]), platform_name="linux", kind="build").status, P.PASS)
        self.assertEqual(P.check_account("arxcovo", acct(groups=["admin"], group_gids=[80]), platform_name="macos", kind="build").status, P.FAIL)
        self.assertEqual(P.check_account("arxcovo", acct(group_gids=[0]), platform_name="linux", kind="build").status, P.FAIL)
        self.assertEqual(P.check_account("arxcovo", acct(gid=0), platform_name="linux", kind="build").status, P.FAIL)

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
        cl = P.check_account("alice", acct(groups=["arxd-control"]), platform_name="linux", kind="client", mode="cluster")
        self.assertEqual(cl.status, P.FAIL)
        # standalone/basic client is NOT subject to control exclusion
        self.assertEqual(P.check_account("alice", acct(groups=["arxd-control"]), platform_name="linux", kind="client", mode="basic").status, P.PASS)
        # build in control group fails only in cluster mode
        self.assertEqual(P.check_account("arxcovo", acct(groups=["arxd-control"]), platform_name="linux", kind="build", mode="cluster").status, P.FAIL)
        self.assertEqual(P.check_account("arxcovo", acct(groups=["arxd-control"]), platform_name="linux", kind="build", mode="basic").status, P.PASS)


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
        template = P.expected_template("com.arxcovo.arxd.plist")
        self.assertIsNotNone(template)
        files = {
            P.MAC_SUPPORT: dinfo(mode=0o755, owner="root", group="wheel"),
            P.MAC_BINARY: finfo(mode=0o755, owner="root", group="wheel"),
            P.MAC_PLIST: finfo(mode=0o644, owner="root", group="wheel", content=template),
        }
        accounts = {"arxcovo": acct(home="/Users/arxcovo")}
        probe = FakeProbe(platform_name="macos", arch="arm64", files=files, accounts=accounts)
        code, out = run(["--platform", "macos", "--mode", "basic"], probe)
        self.assertEqual(code, 0, out)
        bad = dict(files); bad[P.MAC_PLIST] = finfo(mode=0o600, owner="root", group="wheel", content=template)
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
                 "/var": dinfo(0o755, "root", "root"), "/var/lib": dinfo(0o755, "root", "root"),
                 "/etc": dinfo(0o755, "root", "root"),
                 f"{P.CLUSTER_LIB}/control": dinfo(0o2710, "arxd-cluster", "arxd-control")}
        for s in P.CLUSTER_PRIVATE:
            files[f"{P.CLUSTER_LIB}/{s}"] = dinfo(0o700, "arxd-cluster", "arxd-cluster")
        accounts = {"arxcovo": acct(uid=1001), "client1": acct(uid=1002, primary="client1"),
                    "arxd-cluster": acct(uid=1003, primary="arxd-cluster"),
                    "arxd-operator": acct(uid=1004, groups=["arxd-control"], group_gids=[1005], primary="arxd-operator")}
        probe = FakeProbe(files=files, accounts=accounts, groups=["arxd-control"], cidrs=[{"cidr": "10.200.0.10/24", "up": True}])
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", "/var/lib/arxcovo-cluster/control/owner.sock",
                         "--peer-ip", "10.200.0.10", "--issuer-ip", "10.200.0.20", "--role", "joiner"], probe)
        self.assertEqual(code, 0, out)


class ReviewFixTests(unittest.TestCase):
    def test_systemd_anchored(self):
        self.assertIsNone(P.parse_systemd_major("error 999"))
        self.assertEqual(P.systemd_status("error 999")[0], P.FAIL)
        self.assertEqual(P.parse_systemd_major("systemd 254"), 254)

    def test_uid_alias_and_distinct(self):
        c = P.check_distinct_accounts([("a", acct(uid=1001)), ("b", acct(uid=1001))])
        self.assertEqual(c.status, P.FAIL)
        self.assertEqual(P.check_distinct_accounts([("a", acct(uid=1001)), ("b", acct(uid=1002))]).status, P.PASS)

    def test_macos_uid502_zsh(self):
        c = P.check_account("arxcovo", acct(uid=502, shell="/bin/zsh", home="/Users/arxcovo", gid=20), platform_name="macos", kind="build")
        self.assertEqual(c.status, P.PASS, c.detail)
        self.assertEqual(P.check_account("arxcovo", acct(uid=500, shell="/bin/zsh", gid=20), platform_name="macos", kind="build").status, P.FAIL)
        self.assertEqual(P.check_account("arxcovo", acct(uid=502, shell="/bin/sh", gid=0), platform_name="macos", kind="build").status, P.FAIL)

    def test_fixed_daemon_and_group_lookup_warn(self):
        probe = FakeProbe(files={P.LINUX_BINARY: finfo()}, accounts={"arxcovo": acct()})
        code, out = run(["--platform", "linux", "--daemon-account", "evil"], probe)
        self.assertEqual(code, 1)
        self.assertIn("daemon-account", out)
        c = P.check_account("arxcovo", acct(groups_known=False), platform_name="linux", kind="build")
        self.assertEqual(c.status, P.WARN)

    def test_mixed_interfaces_tailscale_peer_fails(self):
        cidrs = [{"cidr": "100.64.1.2/32", "up": True}, {"cidr": "10.200.0.10/24", "up": True}]
        iface, _ = P.select_peer_interface("100.64.1.2", cidrs)
        status, _ = P.issuer_for_peer("10.200.0.20", iface)
        self.assertEqual(status, P.FAIL)  # peer /32 cannot use unrelated LAN /24

    def test_down_absent_peer_and_prefix0(self):
        iface, err = P.select_peer_interface("10.200.0.10", [{"cidr": "10.200.0.10/24", "up": False}])
        self.assertIsNone(iface)
        iface2, _ = P.select_peer_interface("10.200.0.10", [{"cidr": "10.200.0.10/0", "up": True}])
        self.assertIsNone(iface2)
        self.assertEqual(P.issuer_in_subnet("10.200.0.20", [{"cidr": "10.200.0.10/0", "up": True}])[0], P.FAIL)

    def test_ipv4_boundaries(self):
        # Boundary rule applies to ISSUER only, never to the peer's own assigned address.
        self.assertIsNotNone(P.select_peer_interface("10.200.0.0", [{"cidr": "10.200.0.0/24", "up": True}])[0])
        self.assertIsNotNone(P.select_peer_interface("10.200.0.255", [{"cidr": "10.200.0.255/24", "up": True}])[0])
        iface, _ = P.select_peer_interface("10.200.0.10", [{"cidr": "10.200.0.10/24", "up": True}])
        self.assertEqual(P.issuer_for_peer("10.200.0.0", iface)[0], P.FAIL)
        self.assertEqual(P.issuer_for_peer("10.200.0.255", iface)[0], P.FAIL)
        self.assertEqual(P.issuer_for_peer("10.200.0.20", iface)[0], P.PASS)
        # equal address on /32 passes (ports unchecked, noted in detail)
        iface32, _ = P.select_peer_interface("100.64.1.2", [{"cidr": "100.64.1.2/32", "up": True}])
        self.assertEqual(P.issuer_for_peer("100.64.1.2", iface32)[0], P.PASS)

    def test_scoped_ipv6_rejected(self):
        self.assertFalse(P.is_private_ip("fd00::1%eth0"))
        self.assertIsNone(P.parse_ip("fd00::1%eth0"))
        self.assertTrue(P.is_private_ip("fd00::1"))

    def test_joiner_missing_issuer_and_founder_issuer(self):
        probe = FakeProbe(files={P.LINUX_BINARY: finfo()}, accounts={"arxcovo": acct(uid=1001)}, cidrs=[])
        code, out = run(["--platform", "linux", "--mode", "cluster", "--role", "joiner"], probe)
        self.assertEqual(code, 1)
        self.assertIn("issuer-required", out)
        probe2 = FakeProbe(files={P.LINUX_BINARY: finfo()}, accounts={"arxcovo": acct(uid=1001)})
        code2, out2 = run(["--platform", "linux", "--mode", "cluster", "--role", "founder", "--issuer-ip", "10.200.0.20"], probe2)
        self.assertEqual(code2, 1)
        self.assertIn("issuer-role", out2)

    def test_socket_trailing_newline_and_nested(self):
        self.assertFalse(P.validate_owner_socket("/var/lib/arxcovo-cluster/control/owner.sock\n")[0])
        # nested socket inside workspace is caught at run level via disjoint-socket
        files = {P.LINUX_BINARY: finfo(),
                 P.CLUSTER_ETC: dinfo(0o755, "root", "root"), P.CLUSTER_LIB: dinfo(0o755, "root", "root"),
                 "/var": dinfo(), "/var/lib": dinfo(),
                 f"{P.CLUSTER_LIB}/workspace": dinfo(0o700, "arxd-cluster", "arxd-cluster"),
                 f"{P.CLUSTER_LIB}/control": dinfo(0o2710, "arxd-cluster", "arxd-control")}
        for s in P.CLUSTER_PRIVATE:
            files.setdefault(f"{P.CLUSTER_LIB}/{s}", dinfo(0o700, "arxd-cluster", "arxd-cluster"))
        accounts = {"arxcovo": acct(uid=1001), "client1": acct(uid=1002, primary="client1"),
                    "arxd-cluster": acct(uid=1003, primary="arxd-cluster"),
                    "arxd-operator": acct(uid=1004, groups=["arxd-control"], primary="arxd-operator")}
        probe = FakeProbe(files=files, accounts=accounts, groups=["arxd-control"])
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", "/var/lib/arxcovo-cluster/workspace/owner.sock"], probe)
        self.assertEqual(code, 1)
        self.assertIn("disjoint-socket", out)

    def test_ancestor_symlink_and_object_alias(self):
        sym = P.check_dir("/x", dinfo(symlink=True), expected_mode=0o755, expected_owner="root", expected_group="root")
        self.assertEqual(sym.status, P.FAIL)
        alias = P.check_object_identities([("/a", dinfo(dev=1, ino=2)), ("/b", dinfo(dev=1, ino=2))])
        self.assertEqual(alias.status, P.FAIL)
        self.assertEqual(P.check_object_identities([("/a", dinfo(dev=1, ino=2)), ("/b", dinfo(dev=1, ino=3))]).status, P.PASS)

    def test_acl_states(self):
        for state in ("present", "unavailable"):
            c = P.check_dir("/x", dinfo(acl_state=state), expected_mode=0o755, expected_owner="root", expected_group="root")
            self.assertEqual(c.status, P.FAIL, state)
        self.assertEqual(P.check_dir("/x", dinfo(acl_state="absent"), expected_mode=0o755, expected_owner="root", expected_group="root").status, P.PASS)
        # default/mask-only fixtures arrive as present from the probe parser contract
        c2 = P.check_file("/x", finfo(acl_state="present"), expected_mode=0o755, expected_owner="root", expected_group="root")
        self.assertEqual(c2.status, P.FAIL)

    def test_ancestor_acl_and_search(self):
        # ancestor ACL / probe error must never be reported clean
        self.assertIsNotNone(P._acl_issue(dinfo(acl_state="present")))
        self.assertIsNotNone(P._acl_issue(dinfo(acl_state="unavailable")))
        self.assertIsNone(P._acl_issue(dinfo(acl_state="absent")))
        self.assertTrue(P.searchable(dinfo(mode=0o755, owner="root", group="root"), "arxd-cluster", ["arxd-cluster"]))
        self.assertFalse(P.searchable(dinfo(mode=0o700, owner="root", group="root"), "arxd-cluster", ["arxd-cluster"]))

    def test_foreign_and_absent_registration(self):
        template = P.expected_template("arxd.service")
        foreign = P.artifact_check("unit", P.LINUX_UNIT, finfo(content=b"[Unit]\nforeign"), b"[Unit]\nforeign", template)
        self.assertEqual(foreign.status, P.FAIL)
        absent = P.artifact_check("unit", P.LINUX_UNIT, {"exists": False}, None, template)
        self.assertEqual(absent.status, P.PASS)
        hard = P.artifact_check("plist", P.MAC_PLIST, finfo(content=template, nlink=2), template, template)
        self.assertEqual(hard.status, P.FAIL)
        unsafe = P.artifact_check("plist", P.MAC_PLIST, finfo(content=template, ancestors_safe=False), template, template)
        self.assertEqual(unsafe.status, P.FAIL)
        good = P.artifact_check("unit", P.LINUX_UNIT, finfo(mode=0o644, content=template), template, template)
        self.assertEqual(good.status, P.PASS)
        wrong = P.artifact_check("unit", P.LINUX_UNIT, finfo(mode=0o666, owner="alice", content=template), template, template)
        self.assertEqual(wrong.status, P.FAIL)

    def test_windows_platform_override_refused(self):
        probe = FakeProbe(platform_name="win32")
        code, out = run(["--platform", "linux"], probe)
        self.assertEqual(code, 1)
        self.assertIn("Windows host", out)

    def test_dry_run_redaction(self):
        import io as _io
        from contextlib import redirect_stderr, redirect_stdout
        sentinel = "SENTINEL_SECRET_12345"
        out, err = _io.StringIO(), _io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                P.main(["--dry-run-host", "--bogus-flag", sentinel], probe=FakeProbe())
        self.assertEqual(cm.exception.code, 2)
        self.assertNotIn(sentinel, out.getvalue())
        self.assertNotIn(sentinel, err.getvalue())
        self.assertIn("preflight: invalid-arguments", err.getvalue())


class Review2Tests(unittest.TestCase):
    def test_run_bounded_success_overflow_timeout_nonzero(self):
        exe = sys.executable
        state, out = P.run_bounded([exe, "-c", "print('hello')"], cap=1024, timeout=10)
        self.assertEqual((state, out.strip()), ("ok", b"hello"))
        state, out = P.run_bounded([exe, "-c", "import sys; sys.stdout.write('x'*5000)"], cap=1024, timeout=10)
        self.assertIn(state, ("overflow", "unavailable"))
        self.assertNotEqual(state, "ok")
        state, _ = P.run_bounded([exe, "-c", "import sys; sys.stderr.write('x'*5000)"], cap=1024, timeout=10)
        self.assertIn(state, ("overflow", "unavailable"))
        state, _ = P.run_bounded([exe, "-c", "import time; time.sleep(5)"], cap=1024, timeout=1)
        self.assertEqual(state, "timeout")
        state, _ = P.run_bounded([exe, "-c", "raise SystemExit(3)"], cap=1024, timeout=10)
        self.assertEqual(state, "unavailable")
        self.assertNotIn(".communicate(", (ROOT / "preflight-host-onboarding.py").read_text(encoding="utf-8").split("def run_bounded")[1].split("class RealProbe")[0].replace("Never uses\n    communicate()", "").replace("communicate() (which", ""))

    def test_interface_parsers(self):
        ip_text = ("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
                   "    inet 10.200.0.10/32 scope global eth0\n"
                   "    inet 10.200.0.10/24 scope global eth0\n"
                   "3: eth1: <BROADCAST,MULTICAST> mtu 1500\n"
                   "    inet 10.200.0.99/24 scope global eth1\n")
        parsed = P.parse_ip_output(ip_text)
        ifaces, _ = P.peer_interfaces("10.200.0.10", parsed)
        self.assertEqual(len(ifaces), 2)  # /32 before /24 both kept
        self.assertEqual(P.issuer_for_peer_any("10.200.0.20", ifaces)[0], P.PASS)
        down_only, _ = P.peer_interfaces("10.200.0.99", parsed)
        # eth1 has no UP flag in this fixture's block handling: its inet inherits non-UP state
        self.assertEqual(down_only, [])
        mac = ("en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
               "\tinet 10.200.0.10 netmask 0xffffff00 broadcast 10.200.0.255\n"
               "en1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n"
               "\tinet 10.200.0.99 netmask 0xffffff00 broadcast 10.200.0.255\n")
        mp = P.parse_ifconfig_output(mac)
        self.assertEqual(P.peer_interfaces("10.200.0.10", mp)[0] and len(P.peer_interfaces("10.200.0.10", mp)[0]), 1)
        self.assertEqual(P.peer_interfaces("10.200.0.99", mp)[0], [])

    def test_parse_local_databases(self):
        users = P.parse_passwd("arxcovo:x:1001:1001::/var/lib/arxcovo-build:/bin/sh\n")
        self.assertEqual(users["arxcovo"]["uid"], 1001)
        groups = P.parse_group("arxd-control:x:1005:arxd-operator\nsudo:x:27:arxcovo\n")
        self.assertEqual(groups["arxd-control"]["gid"], 1005)
        rec = P.parse_dscl_user("RecordName: arxcovo\nUniqueID: 502\nPrimaryGroupID: 20\nUserShell: /bin/zsh\nGeneratedUID: 12345678-1234-1234-1234-123456789abc\n")
        self.assertEqual(rec["UniqueID"], "502")

    def test_nss_only_numeric_and_lookup_failure(self):
        nss = acct(uid=1001, local=False)
        self.assertEqual(P.check_account("ghost", nss, platform_name="linux", kind="build").status, P.FAIL)
        # numeric selectors resolve through the probe contract
        probe = FakeProbe(accounts={"1001": acct(uid=1001, name="arxcovo")}, files={P.LINUX_BINARY: finfo()})
        code, _ = run(["--platform", "linux", "--build-account", "1001"], probe)
        self.assertEqual(code, 0)
        # group-lookup failure still catches invalid UID/shell first
        bad = P.check_account("arxcovo", acct(uid=10, shell="/usr/sbin/nologin", groups_known=False), platform_name="linux", kind="build")
        self.assertEqual(bad.status, P.FAIL)
        # standalone UID alias rejected
        probe2 = FakeProbe(files={P.LINUX_BINARY: finfo()},
                           accounts={"arxcovo": acct(uid=1001), "client1": acct(uid=1001, primary="client1")})
        code2, out2 = run(["--platform", "linux", "--client-account", "client1"], probe2)
        self.assertEqual(code2, 1)
        self.assertIn("accounts-distinct-standalone", out2)
        # control by numeric GID
        op = P.check_account("arxd-operator", acct(uid=1004, groups=[], group_gids=[1005]), platform_name="linux", kind="operator", control_gid=1005)
        self.assertEqual(op.status, P.PASS)

    def test_missing_macos_plist_and_lstat_error(self):
        probe = FakeProbe(platform_name="macos", arch="arm64",
                          files={P.MAC_SUPPORT: dinfo(mode=0o755, owner="root", group="wheel"), P.MAC_BINARY: finfo(mode=0o755, owner="root", group="wheel")},
                          accounts={"arxcovo": acct(uid=502, shell="/bin/zsh", home="/Users/arxcovo", gid=20)})
        code, out = run(["--platform", "macos"], probe)
        self.assertEqual(code, 0, out)  # absent plist = coherent fresh PASS, no conflicting FAIL
        err = P.artifact_check("plist", P.MAC_PLIST, {"exists": False, "lstat_error": "permission-denied"}, None, b"x")
        self.assertEqual(err.status, P.FAIL)
        nonloc = P.artifact_check("unit", P.LINUX_UNIT,
                                  {**finfo(mode=0o644, content=b"x"), "local_fs": False}, b"x", b"x")
        self.assertEqual(nonloc.status, P.FAIL)

    def test_descriptor_and_fifo(self):
        self.assertTrue(P.descriptor_issues({"is_file": False, "nlink": 1, "uid": 0, "gid": 0, "mode": 0o644}))
        self.assertEqual(P.descriptor_issues({"is_file": True, "nlink": 1, "uid": 0, "gid": 0, "mode": 0o644, "local_fs": True, "acl_state": "absent"}), [])
        fifo = P.artifact_check("unit", P.LINUX_UNIT, finfo(is_file=False, content=None), None, b"x")
        self.assertEqual(fifo.status, P.FAIL)

    @unittest.skipUnless(hasattr(__import__("os"), "mkfifo"), "POSIX fifo only")
    def test_real_reader_refuses_fifo_without_open(self):
        import tempfile
        probe = P.RealProbe()
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "fifo"
            __import__("os").mkfifo(path)
            called = []
            orig_open = P.os.open
            P.os.open = lambda *a, **k: called.append(a) or orig_open(*a, **k)
            try:
                info, content = probe.read_artifact(str(path))
            finally:
                P.os.open = orig_open
            self.assertIsNone(content)
            self.assertTrue(info.get("refused_nonregular"))

    def test_abbrev_redaction(self):
        import io as _io
        from contextlib import redirect_stderr, redirect_stdout
        for argv in (["--dry-run-host", "--bogus", "SENTINEL_SECRET_12345"],
                     ["--dry-run-hos", "--bogus", "SENTINEL_SECRET_12345"]):
            out, err = _io.StringIO(), _io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit):
                    P.main(argv, probe=FakeProbe())
            self.assertNotIn("SENTINEL_SECRET_12345", out.getvalue() + err.getvalue(), argv)
            self.assertIn("preflight: invalid-arguments", err.getvalue())

    def _cluster_probe(self, files_extra=None, socket="/var/lib/arxcovo-cluster/control/owner.sock"):
        files = {P.LINUX_BINARY: finfo(),
                 P.CLUSTER_ETC: dinfo(0o755, "root", "root"), P.CLUSTER_LIB: dinfo(0o755, "root", "root"),
                 f"{P.CLUSTER_LIB}/control": dinfo(0o2710, "arxd-cluster", "arxd-control")}
        for s in P.CLUSTER_PRIVATE:
            files[f"{P.CLUSTER_LIB}/{s}"] = dinfo(0o700, "arxd-cluster", "arxd-cluster")
        if files_extra:
            files.update(files_extra)
        accounts = {"arxcovo": acct(uid=1001), "client1": acct(uid=1002, primary="client1"),
                    "arxd-cluster": acct(uid=1003, primary="arxd-cluster"),
                    "arxd-operator": acct(uid=1004, groups=["arxd-control"], group_gids=[1005], primary="arxd-operator")}
        return FakeProbe(files=files, accounts=accounts, groups=["arxd-control"]), socket

    def test_topology_failures(self):
        # socket under /etc/arxcovo
        probe, _ = self._cluster_probe()
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", "/etc/arxcovo/control/owner.sock"], probe)
        self.assertEqual(code, 1)
        self.assertIn("disjoint", out)
        # world-writable /var/lib
        probe2, sock = self._cluster_probe({"/var/lib": dinfo(0o777, "root", "root")})
        code2, out2 = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                           "--owner-socket", sock], probe2)
        self.assertEqual(code2, 1)
        self.assertIn("ancestor-writable", out2)
        # symlink on config chain + ACL on /etc (outside socket route)
        probe3, sock3 = self._cluster_probe({P.CLUSTER_ETC: dinfo(0o755, "root", "root", symlink=True),
                                             "/etc": dinfo(0o755, "root", "root", acl_state="present")})
        code3, out3 = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                           "--owner-socket", sock3], probe3)
        self.assertEqual(code3, 1)
        self.assertIn("FAIL", out3)
        # bind alias cluster vs service root
        probe4, sock4 = self._cluster_probe({P.CLUSTER_LIB: dinfo(0o755, "root", "root", dev=7, ino=42),
                                             "/var/lib/arxcovo": dinfo(0o755, "root", "root", dev=7, ino=42)})
        code4, out4 = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                           "--owner-socket", sock4], probe4)
        self.assertEqual(code4, 1)
        self.assertIn("object-identity", out4)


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


class Review3Tests(unittest.TestCase):
    def test_no_ctypes_fstatfs_and_real_locality_adapter(self):
        import os
        import tempfile
        source = (ROOT / "preflight-host-onboarding.py").read_text(encoding="utf-8")
        self.assertNotIn("ctypes", source)
        self.assertNotIn("fstatfs", source)
        self.assertNotIn("D:/Temp", source)
        self.assertNotIn("TemporaryDirectory(dir=", source)
        probe = P.RealProbe()
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "regular"
            path.write_bytes(b"locality")
            fd = os.open(path, os.O_RDONLY)
            try:
                live = probe.locality_for_fd(fd)
                mounted = "36 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
                self.assertEqual(P.locality_from_mountinfo(8, 1, mounted), "local")
                self.assertEqual(P.locality_from_mountinfo(8, 1, "36 1 8:1 / / rw - nfs server:/export rw\n"), "remote")
                self.assertEqual(P.locality_from_mountinfo(8, 1, "36 1 8:1 / / rw - mystery /dev/x rw\n"), "unavailable")
                self.assertEqual(P.fs_locality(fd, platform_name="darwin", mountinfo_text=mounted), "unavailable")
                if hasattr(os, "major"):
                    st = os.fstat(fd)
                    major, minor = os.major(st.st_dev), os.minor(st.st_dev)
                    matched = f"36 1 {major}:{minor} / / rw - ext4 /dev/sda1 rw\n"
                    self.assertEqual(P.fs_locality(fd, platform_name="linux", mountinfo_text=matched), "local")
            finally:
                os.close(fd)
        if sys.platform == "darwin":
            self.assertEqual(live, "unavailable")
        elif sys.platform.startswith("linux"):
            self.assertEqual(live, "local")
        else:
            self.assertEqual(live, "unavailable")

    def test_partial_read_error_is_not_ok(self):
        class Stream:
            def __init__(self, fd):
                self.fd = fd
                self.closed = False

            def fileno(self):
                return self.fd

            def close(self):
                self.closed = True

        class Proc:
            def __init__(self):
                self.stdout = Stream(31)
                self.stderr = Stream(32)
                self.returncode = 0

            def wait(self, timeout=None):
                return 0

            def kill(self):
                self.returncode = -9

        calls = {}

        def fake_read(fd, _n):
            calls[fd] = calls.get(fd, 0) + 1
            if fd == 32:
                return b""
            if calls[fd] == 1:
                return b"partial-secret"
            raise OSError(5, "read failed")

        orig = P.os.read
        P.os.read = fake_read
        try:
            state, out = P._run_bounded_proc(Proc(), cap=1024, timeout=2)
        finally:
            P.os.read = orig
        self.assertNotEqual(state, "ok")
        self.assertEqual(out, b"")

    def test_eof_after_deadline_returns_timeout_without_close(self):
        import threading
        import time
        release = threading.Event()

        class Stream:
            def __init__(self, fd):
                self.fd = fd
                self.closed = False

            def fileno(self):
                return self.fd

            def close(self):
                self.closed = True

        class Proc:
            def __init__(self):
                self.stdout = Stream(41)
                self.stderr = Stream(42)
                self.returncode = None
                self.waits = 0

            def wait(self, timeout=None):
                self.waits += 1
                if self.waits == 1:
                    time.sleep(0.05)
                    raise subprocess.TimeoutExpired("cmd", timeout or 0)
                self.returncode = -9
                return -9

            def kill(self):
                self.returncode = -9

        def fake_read(_fd, _n):
            release.wait(timeout=3)
            return b""

        orig = P.os.read
        P.os.read = fake_read
        proc = Proc()
        started = time.monotonic()
        try:
            state, _out = P._run_bounded_proc(proc, cap=1024, timeout=0.2)
        finally:
            release.set()
            P.os.read = orig
        self.assertEqual(state, "timeout")
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertFalse(proc.stdout.closed)
        self.assertFalse(proc.stderr.closed)

    def test_linux_nss_sudo_gid_absent_from_group_file_fails(self):
        class Nss:
            pw_name, pw_uid, pw_gid = "arxcovo", 1001, 1001
            pw_dir, pw_shell = "/var/lib/arxcovo-build", "/bin/sh"

        passwd = "arxcovo:x:1001:1001::/var/lib/arxcovo-build:/bin/sh\n"
        group = "arxcovo:x:1001:\n"  # sudo is not a member here
        called = {}

        def groups_of(name, gid):
            called["getgrouplist"] = (name, gid)
            return [1001, 27]

        acct = P.linux_account_from_sources(
            "arxcovo", passwd, group, nss=Nss(), getgrouplist_fn=groups_of,
            resolve_gid=lambda name: 27 if name == "sudo" else None, protection="ok")
        self.assertEqual(called["getgrouplist"][0], "arxcovo")
        self.assertIn(27, acct["group_gids"])
        self.assertNotIn("sudo", acct["groups"])
        checked = P.check_account("arxcovo", acct, platform_name="linux", kind="build")
        self.assertEqual(checked.status, P.FAIL, checked.detail)

    def test_malformed_and_duplicate_passwd_rejected(self):
        class Nss:
            pw_name, pw_uid, pw_gid = "arxcovo", 1001, 1001
            pw_dir, pw_shell = "/var/lib/arxcovo-build", "/bin/sh"

        malformed = "arxcovo:x:1001:1001::/var/lib/arxcovo-build:/bin/sh\nnot-a-valid-line\n"
        acct = P.linux_account_from_sources("arxcovo", malformed, "arxcovo:x:1001:\n", nss=Nss(),
                                            getgrouplist_fn=lambda _n, _g: [1001], protection="ok")
        checked = P.check_account("arxcovo", acct, platform_name="linux", kind="build")
        self.assertEqual(checked.status, P.FAIL)
        self.assertIn("malformed", checked.detail)
        duplicate = ("arxcovo:x:1001:1001::/var/lib/arxcovo-build:/bin/sh\n"
                     "other:x:1001:1002::/var/lib/other:/bin/sh\n")
        acct2 = P.linux_account_from_sources("arxcovo", duplicate, "arxcovo:x:1001:\n", nss=Nss(),
                                             getgrouplist_fn=lambda _n, _g: [1001], protection="ok")
        checked2 = P.check_account("arxcovo", acct2, platform_name="linux", kind="build")
        self.assertEqual(checked2.status, P.FAIL)
        self.assertIn("duplicate", checked2.detail)

    def test_macos_remote_original_node_name_rejected(self):
        rec = {"RecordName": "arxcovo", "UniqueID": "502", "PrimaryGroupID": "20",
               "UserShell": "/bin/zsh", "NFSHomeDirectory": "/Users/arxcovo",
               "GeneratedUID": "12345678-1234-1234-1234-123456789abc",
               "OriginalNode": "/LDAPv3/ignored-wrong-attribute",
               "OriginalNodeName": "/LDAPv3/directory.example"}
        acct = P.macos_account_from_record(rec, group_gids=[20], groups=["staff"], groups_known=True)
        self.assertTrue(acct["remote_origin"])
        checked = P.check_account("arxcovo", acct, platform_name="macos", kind="build")
        self.assertEqual(checked.status, P.FAIL, checked.detail)
        self.assertIn("remote", checked.detail)
        local = dict(rec)
        del local["OriginalNodeName"]
        acct2 = P.macos_account_from_record(local, group_gids=[20], groups=["staff"], groups_known=True)
        self.assertFalse(acct2["remote_origin"])
        self.assertTrue(acct2["uuid_valid"])
        self.assertEqual(P.check_account("arxcovo", acct2, platform_name="macos", kind="build").status, P.PASS)

    def test_up_flag_ignores_operstate_down(self):
        payload = json.dumps([
            {"ifname": "eth0", "flags": ["BROADCAST", "MULTICAST", "UP"], "operstate": "DOWN",
             "addr_info": [{"local": "10.200.0.10", "prefixlen": 24}]},
            {"ifname": "eth1", "flags": ["BROADCAST", "MULTICAST"], "operstate": "UP",
             "addr_info": [{"local": "10.200.0.99", "prefixlen": 24}]},
        ])
        parsed = P.parse_ip_json(payload)
        self.assertEqual(P.peer_interfaces("10.200.0.10", parsed)[0][0]["up"], True)
        self.assertEqual(P.peer_interfaces("10.200.0.99", parsed)[0], [])
        text = ("2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc state DOWN\n"
                "    inet 10.200.0.10/24 scope global eth0\n"
                "3: eth1: <BROADCAST,MULTICAST> mtu 1500 qdisc state UP\n"
                "    inet 10.200.0.99/24 scope global eth1\n")
        parsed_text = P.parse_ip_output(text)
        self.assertTrue(P.peer_interfaces("10.200.0.10", parsed_text)[0])
        self.assertEqual(P.peer_interfaces("10.200.0.99", parsed_text)[0], [])

    def test_provisioned_cluster_layout_passes(self):
        daemon_search, operator_search = P.cluster_search_targets("/var/lib/arxcovo-cluster/control")
        self.assertNotIn(P.CLUSTER_CONFIG, daemon_search + operator_search)
        self.assertEqual(P.config_parent_chain(), ["/", "/etc", "/etc/arxcovo-cluster"])
        for root in P.SERVICE_ROOTS + ["/var/lib/arxcovo-build/work"]:
            self.assertNotIn(root, daemon_search)
            self.assertNotIn(root, operator_search)
        workspace = "/var/lib/arxcovo-build/work"
        extra = {
            P.CLUSTER_CONFIG: finfo(mode=0o600, owner="arxd-cluster", group="arxd-cluster"),
            "/etc/arxcovo": dinfo(0o700, "root", "root", dev=3, ino=30),
            "/var/lib/arxcovo-build": dinfo(0o755, "root", "root", dev=3, ino=31),
            workspace: dinfo(0o755, "arxcovo", "arxcovo", dev=3, ino=32),
        }
        probe, sock = self._review2_cluster(extra)
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", sock, "--workspace", workspace], probe)
        self.assertEqual(code, 0, out)
        self.assertIn("cluster-config-file", out)
        self.assertNotIn("is not a directory", out)

    def _review2_cluster(self, files_extra):
        files = {P.LINUX_BINARY: finfo(),
                 P.CLUSTER_ETC: dinfo(0o755, "root", "root", dev=1, ino=1),
                 P.CLUSTER_LIB: dinfo(0o755, "root", "root", dev=1, ino=2),
                 f"{P.CLUSTER_LIB}/control": dinfo(0o2710, "arxd-cluster", "arxd-control", dev=1, ino=3)}
        n = 10
        for s in P.CLUSTER_PRIVATE:
            files[f"{P.CLUSTER_LIB}/{s}"] = dinfo(0o700, "arxd-cluster", "arxd-cluster", dev=1, ino=n)
            n += 1
        files.update(files_extra)
        accounts = {"arxcovo": acct(uid=1001), "client1": acct(uid=1002, primary="client1"),
                    "arxd-cluster": acct(uid=1003, primary="arxd-cluster"),
                    "arxd-operator": acct(uid=1004, groups=["arxd-control"], group_gids=[1005], primary="arxd-operator")}
        return FakeProbe(files=files, accounts=accounts, groups=["arxd-control"]), "/var/lib/arxcovo-cluster/control/owner.sock"

    def test_root_acl_unknown_acl_and_config_permission(self):
        self.assertEqual(P.acl_state_of({"acl_state": "mystery"}), "unavailable")
        self.assertEqual(P.acl_state_of({"acl_state": "unknown"}), "unavailable")
        unknown = P.check_dir("/x", dinfo(acl_state="mystery"), expected_mode=0o755,
                              expected_owner="root", expected_group="root")
        self.assertEqual(unknown.status, P.FAIL)
        root = dinfo(0o755, "root", "root", acl_state="present")
        self.assertTrue(P.owner_ancestor_issues(root, "linux"))
        self.assertEqual(P.classify_leaf_error(FileNotFoundError(2, "missing")), "absent")
        self.assertEqual(P.classify_leaf_error(PermissionError(13, "denied")), "error")
        probe, sock = self._review2_cluster({
            "/": dinfo(0o755, "root", "root", acl_state="present"),
        })
        code, out = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                         "--owner-socket", sock], probe)
        self.assertEqual(code, 1)
        self.assertIn("ancestor-acl:/", out)
        probe2, sock2 = self._review2_cluster({
            P.CLUSTER_CONFIG: {"exists": False, "lstat_error": "PermissionError"},
        })
        code2, out2 = run(["--platform", "linux", "--mode", "cluster", "--client-account", "client1",
                           "--owner-socket", sock2], probe2)
        self.assertEqual(code2, 1)
        self.assertIn("cluster-config-file", out2)
        self.assertIn("PermissionError", out2)
        self.assertNotIn("not yet created", out2)

    def test_registration_ancestor_policy_and_absent_leaf(self):
        daemon = dinfo(0o755, "arxd-cluster", "arxd-cluster")
        sticky = dinfo(0o1777, "root", "root")
        wrong_gid = dinfo(0o755, "root", "staff")
        root = dinfo(0o755, "root", "root", acl_state="absent")
        self.assertTrue(P.evaluate_owner_ancestors([root, daemon], "linux"))
        self.assertTrue(P.evaluate_owner_ancestors([root, sticky], "linux"))
        self.assertTrue(P.evaluate_owner_ancestors([root, wrong_gid], "linux"))
        self.assertFalse(P.evaluate_owner_ancestors([wrong_gid], "macos"))
        absent = {"exists": False, "ancestors_safe": False}
        checked = P.artifact_check("unit", P.LINUX_UNIT, absent, None, b"template")
        self.assertEqual(checked.status, P.FAIL)
        self.assertIn("ancestor", checked.detail)
        calls = []

        def fake_listxattr(target, *args, **kwargs):
            calls.append(target)
            return ["system.posix_acl_access"]

        orig = getattr(P.os, "listxattr", None)
        P.os.listxattr = fake_listxattr
        try:
            self.assertEqual(P.RealProbe()._acl_state_fd(7), "present")
        finally:
            if orig is None:
                del P.os.listxattr
            else:
                P.os.listxattr = orig
        self.assertEqual(calls, [7])


if __name__ == "__main__":
    unittest.main()
