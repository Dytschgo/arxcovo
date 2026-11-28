#!/usr/bin/env python3
"""Read-only Mac mini (macOS) & Linux host onboarding preflight helper.
Stdlib only. Never calls sudo, never modifies files/users/groups/services.
Rules mirror docs/host-onboarding.md and Rust sources cited there
(layout.rs, native_unix.rs, native_macos_policy.rs, cluster_install.rs,
cluster_runtime/install.rs, cluster_owner.rs, owner_query.rs).
Safe with ``python3 -I -B``. Real hardware onboarding is unverified.
"""
import argparse
import ipaddress
import json
import os
import platform as _platform
import re
import subprocess
import sys

DOC = "docs/host-onboarding.md"
PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
LINUX_BINARY = "/usr/local/libexec/arxcovo/arxd"
LINUX_UNIT = "/etc/systemd/system/arxd.service"
LINUX_DROPIN = "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf"
MAC_BINARY = "/Library/Application Support/Arxcovo/libexec/arxd"
MAC_SUPPORT = "/Library/Application Support/Arxcovo"
MAC_PLIST = "/Library/LaunchDaemons/com.arxcovo.arxd.plist"
CLUSTER_ETC = "/etc/arxcovo-cluster"
CLUSTER_LIB = "/var/lib/arxcovo-cluster"
CLUSTER_PRIVATE = ["workspace", "state", "credentials", "wrap", "history", "pki", "pki/custody"]
DAEMON_ACCOUNT = "arxd-cluster"
MAC_SHELLS = {"/bin/zsh", "/bin/bash", "/bin/sh", "/bin/ksh", "/bin/csh", "/bin/tcsh"}
OUTPUT_CAP = 65536
TRUSTED = {
    "systemctl": ["/usr/bin/systemctl", "/bin/systemctl"],
    "launchctl": ["/bin/launchctl", "/usr/bin/launchctl"],
    "getfacl": ["/usr/bin/getfacl", "/bin/getfacl"],
    "ls": ["/bin/ls", "/usr/bin/ls"],
    "ip": ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
    "ifconfig": ["/sbin/ifconfig", "/usr/sbin/ifconfig"],
}


class Check:
    __slots__ = ("name", "status", "detail", "remediation")

    def __init__(self, name, status, detail, remediation=""):
        self.name, self.status, self.detail, self.remediation = name, status, detail, remediation

    def to_dict(self):
        return {"name": self.name, "status": self.status, "detail": self.detail, "remediation": self.remediation}


def rem(action):
    return f"{action} (see {DOC})"


# ---------- pure helpers ----------
def parse_systemd_major(text):
    """Anchored header only: first line must be `systemd <num>`."""
    if not text:
        return None
    first = text.lstrip("\ufeff").splitlines()[0] if text.splitlines() else ""
    m = re.match(r"systemd\s+(\d+)\b", first.strip())
    return int(m.group(1)) if m else None


def systemd_status(text):
    v = parse_systemd_major(text)
    if v is None:
        return FAIL, "systemd version unavailable/refused (no anchored systemd header from a successful systemctl --version)"
    return (PASS, f"systemd {v} >= 254") if v >= 254 else (FAIL, f"systemd {v} < 254")


def is_login_shell(shell, platform_name="linux"):
    if platform_name == "macos":
        return shell in MAC_SHELLS
    if not shell or not shell.strip():
        return False
    s = shell.strip()
    return not (s.endswith("nologin") or s.endswith("false"))


def parse_ip(value):
    """Reject scoped (zone-id) addresses like fd00::1%eth0."""
    if value is None:
        return None
    v = str(value).strip()
    if "%" in v:
        return None
    try:
        return ipaddress.ip_address(v)
    except ValueError:
        return None


def is_private_ip(value):
    ip = parse_ip(value)
    if ip is None or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in ipaddress.ip_network(n) for n in
                   ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"])
    return ip in ipaddress.ip_network("fc00::/7")


def validate_owner_socket(value):
    if not value:
        return False, "owner socket path is empty"
    if len(value.encode("utf-8")) > 100:
        return False, "owner socket exceeds 100 bytes"
    # fullmatch + ASCII: `$` would wrongly accept a trailing newline
    if not value.isascii() or not re.fullmatch(r"[A-Za-z0-9/._-]+", value):
        return False, "owner socket contains characters outside A-Z a-z 0-9 / _ - ."
    if not value.startswith("/") or value.startswith("//"):
        return False, "owner socket must be an absolute POSIX path"
    if any(p in ("", ".", "..") for p in value.split("/")[1:]):
        return False, "owner socket path is not canonical"
    parent = value.rsplit("/", 1)[0]
    if parent in ("", "/"):
        return False, "owner socket must not be directly under /"
    return True, "owner socket path is valid"


def socket_parent(value):
    return value.rsplit("/", 1)[0] if value and "/" in value else ""


def paths_overlap(a, b):
    def norm(p):
        return "/" + "/".join([c for c in p.split("/") if c])
    a, b = norm(a), norm(b)
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _norm_iface(entry):
    """Entry: '10.0.0.1/24' str, or dict(cidr=..., up=bool). Returns dict or None."""
    if isinstance(entry, dict):
        cidr, up = entry.get("cidr", ""), bool(entry.get("up", True))
    else:
        cidr, up = str(entry), True
    try:
        iface = ipaddress.ip_interface(cidr)
    except ValueError:
        return None
    return {"ip": iface.ip, "prefix": iface.network.prefixlen, "network": iface.network, "up": up, "cidr": cidr}


def _boundary_ok(ip, prefix):
    """Reject IPv4 network/broadcast except on /31 and /32 (Rust covers())."""
    if not isinstance(ip, ipaddress.IPv4Address) or prefix >= 31:
        return True
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return ip not in (net.network_address, net.broadcast_address)


def issuer_in_subnet(issuer_ip, interface_cidrs):
    issuer = parse_ip(issuer_ip)
    if issuer is None:
        return FAIL, "issuer IP is invalid or scoped (zone IDs are refused)"
    for entry in interface_cidrs or []:
        iface = _norm_iface(entry)
        if iface is None or not iface["up"] or iface["ip"].version != issuer.version:
            continue
        if iface["prefix"] == 0:
            continue
        if issuer in iface["network"] and _boundary_ok(issuer, iface["prefix"]):
            return PASS, "issuer lies within the interface subnet"
    return FAIL, "issuer does not lie within any usable non-/0 interface subnet (/32 Tailscale interfaces cannot contain a distinct founder address)"


def select_peer_interface(peer_ip, interface_cidrs):
    """Return (iface, error_detail). Peer must be on an UP interface with its exact address."""
    peer = parse_ip(peer_ip)
    if peer is None:
        return None, "peer IP is invalid or scoped (zone IDs are refused)"
    for entry in interface_cidrs or []:
        iface = _norm_iface(entry)
        if iface is None or iface["ip"] != peer:
            continue
        if not iface["up"]:
            return None, "peer IP is assigned only to a down interface"
        if iface["prefix"] == 0:
            return None, "peer interface prefix /0 is refused"
        if not _boundary_ok(peer, iface["prefix"]):
            return None, "peer IP is the IPv4 network or broadcast address of its subnet (except /31 and /32)"
        return iface, ""
    return None, "peer IP is not assigned to any local interface"


def issuer_for_peer(issuer_ip, peer_iface):
    """Bind issuer check strictly to the selected peer interface."""
    issuer = parse_ip(issuer_ip)
    if issuer is None or peer_iface is None:
        return FAIL, "issuer IP is invalid/scoped or peer interface is unavailable"
    if issuer.version != peer_iface["ip"].version:
        return FAIL, "issuer and peer address families differ"
    if peer_iface["prefix"] == 0:
        return FAIL, "peer interface prefix /0 is refused"
    if issuer in peer_iface["network"] and _boundary_ok(issuer, peer_iface["prefix"]):
        return PASS, "issuer lies within the selected peer interface subnet (ports are outside preflight input and remain unchecked)"
    return FAIL, "issuer does not lie within the selected peer interface subnet (a /32 peer interface can only contain the peer itself; ports remain unchecked)"


def acl_state_of(info):
    """Normalize acl_state/has_acl to absent|present|unavailable."""
    if info is None:
        return "unavailable"
    state = info.get("acl_state")
    if state in ("absent", "present", "unavailable"):
        return state
    if info.get("has_acl") is True:
        return "present"
    if info.get("has_acl") is False or "has_acl" in (info or {}):
        return "absent"
    return "absent"


def _acl_issue(info):
    state = acl_state_of(info)
    if state == "present":
        return "POSIX ACL entries present (hard Rust check: no access or default POSIX ACL; runbook also prohibits ACLs here)"
    if state == "unavailable":
        return "ACL observation unavailable/refused (never report clean when the ACL probe is missing or fails; hard Rust check would refuse)"
    return None


def check_account(name, acct, *, platform_name, kind, control_group="arxd-control",
                  mode="basic", control_exclusion=None):
    if control_exclusion is None:
        control_exclusion = (mode == "cluster")
    label = f"account:{name}"
    if acct is None:
        return Check(label, FAIL, f"account {name} was not found", rem(f"Create account {name} as a standard account"))
    if acct.get("groups_known") is False:
        return Check(label, WARN, f"supplementary group lookup for {name} failed; membership is unverified (not PASS)",
                     rem(f"Manually verify group membership for {name}"))
    issues = []
    uid = acct.get("uid")
    try:
        uid_int = int(uid)
    except (TypeError, ValueError):
        uid_int = -1
    gid_int = acct.get("gid")
    group_gids = set(acct.get("group_gids") or [])
    groups = set(acct.get("groups") or [])
    shell = acct.get("shell", "")
    if platform_name == "macos":
        if uid_int < 501 or uid_int == 65534:
            issues.append(f"UID {uid} is not a macOS local ordinary UID (>= 501, native_macos_policy)")
        if name == "root" or name.startswith("_"):
            issues.append("macOS account name is a system name")
        if gid_int == 0 or gid_int == "0":
            issues.append("primary GID 0 is refused on macOS")
        if shell not in MAC_SHELLS:
            issues.append(f"shell {shell!r} is not in the macOS allowed shell list")
        is_admin = (80 in group_gids) or ("admin" in groups) or (0 in group_gids) or ("wheel" in groups and 0 in group_gids)
    else:
        if uid_int < 1000:
            issues.append(f"UID {uid} is below 1000 (system accounts are refused)")
        if not is_login_shell(shell, "linux"):
            issues.append(f"shell {shell!r} is not a login shell (nologin/false refused)")
        # Linux: GID 0 and sudo/wheel resolved by GID in Rust; names are fixtures for those GIDs.
        # A Linux group merely named `admin` is NOT banned.
        is_admin = (0 in group_gids) or (gid_int in (0, "0")) or bool(groups & {"sudo", "wheel"})
    if kind in ("build", "daemon") and is_admin:
        issues.append("account is in a privileged group (GID 0 or sudo/wheel on Linux; admin GID 80/wheel GID 0 on macOS)")
    if kind == "build":
        if control_exclusion and control_group in groups:
            issues.append(f"build account must not be in control group {control_group} in cluster mode")
        home = acct.get("home") or ""
        if platform_name == "linux" and (home == "/home" or home.startswith("/home/")):
            issues.append("build account home is under /home on Linux (the drop-in hides /home)")
    elif kind == "daemon":
        if name != DAEMON_ACCOUNT:
            issues.append(f"daemon account is fixed to {DAEMON_ACCOUNT} (cluster_install.rs)")
        primary = acct.get("primary_group")
        if primary is not None and primary != name:
            issues.append("daemon account does not have its own primary group (runbook convention)")
    elif kind == "operator":
        if control_group not in groups:
            issues.append(f"operator account is not in control group {control_group}")
    elif kind in ("client", "agent"):
        if control_exclusion and control_group in groups:
            issues.append(f"{kind} account must not be in control group {control_group} in cluster mode")
    if issues:
        return Check(label, FAIL, "; ".join(issues), rem(f"Fix account {name} per the account rules"))
    return Check(label, PASS, f"account {name} satisfies the {kind} rules", "")


def check_distinct_accounts(pairs):
    """pairs: [(name, acct)] — distinct by numeric UID as well as name."""
    names = [n for n, _ in pairs if n]
    uids = []
    for _, a in pairs:
        if a is not None and a.get("uid") is not None:
            try:
                uids.append(int(a.get("uid")))
            except (TypeError, ValueError):
                pass
    if len(set(names)) != len(names):
        return Check("accounts-distinct", FAIL, "cluster account names are not distinct",
                     rem("Use four distinct accounts: daemon, operator, agent/client and build"))
    if len(set(uids)) != len(uids):
        return Check("accounts-distinct", FAIL, "two cluster account names alias the same numeric UID",
                     rem("Use four distinct numeric UIDs for daemon, operator, agent/client and build"))
    return Check("accounts-distinct", PASS, "cluster accounts are distinct by name and numeric UID", "")


def _meta_issues(info, expected_mode, expected_owner, expected_group):
    issues = []
    mode = info.get("mode")
    if mode is not None and int(mode) != expected_mode:
        issues.append(f"mode {int(mode):04o} != expected {expected_mode:04o}")
    if expected_mode == 0o2710 and mode is not None and not (int(mode) & 0o2000):
        issues.append("setgid bit is missing (expected 2710, not 0710)")
    if info.get("owner") not in (None, expected_owner):
        issues.append(f"owner {info.get('owner')} != {expected_owner}")
    if info.get("group") not in (None, expected_group):
        issues.append(f"group {info.get('group')} != {expected_group}")
    acl = _acl_issue(info)
    if acl:
        issues.append(acl)
    return issues


def check_dir(path, info, *, expected_mode, expected_owner, expected_group):
    if info is None or not info.get("exists"):
        return Check(f"dir:{path}", FAIL, f"directory {path} is missing",
                     rem(f"Create {path} with mode {expected_mode:04o} {expected_owner}:{expected_group} (runbook convention)"))
    if info.get("is_symlink"):
        return Check(f"dir:{path}", FAIL, f"{path} is a symlink", rem(f"Replace the symlink at {path} with a real directory"))
    if not info.get("is_dir", True):
        return Check(f"dir:{path}", FAIL, f"{path} is not a directory", rem(f"Replace {path} with a real directory"))
    issues = _meta_issues(info, expected_mode, expected_owner, expected_group)
    if issues:
        return Check(f"dir:{path}", FAIL, "; ".join(issues), rem(f"Fix {path} ownership, mode and ACLs"))
    return Check(f"dir:{path}", PASS, f"{path} is {expected_mode:04o} {expected_owner}:{expected_group} with no ACL", "")


def check_file(path, info, *, expected_mode, expected_owner, expected_group):
    if info is None or not info.get("exists"):
        return Check(f"file:{path}", FAIL, f"file {path} is missing", rem(f"Install {path} with mode {expected_mode:04o} {expected_owner}:{expected_group}"))
    if info.get("is_symlink"):
        return Check(f"file:{path}", FAIL, f"{path} is a symlink", rem(f"Replace the symlink at {path} with a regular file"))
    if not info.get("is_file", True):
        return Check(f"file:{path}", FAIL, f"{path} is not a regular file", rem(f"Replace {path} with a regular file"))
    if info.get("nlink") not in (None, 1):
        return Check(f"file:{path}", FAIL, f"{path} has hard-link count {info.get('nlink')} != 1", rem(f"Replace {path} with a single-link regular file"))
    issues = _meta_issues(info, expected_mode, expected_owner, expected_group)
    if issues:
        return Check(f"file:{path}", FAIL, "; ".join(issues), rem(f"Fix {path} ownership, mode and ACLs"))
    return Check(f"file:{path}", PASS, f"{path} is {expected_mode:04o} {expected_owner}:{expected_group}", "")


def searchable(info, user_name, group_names):
    """POSIX search (x) bit for identity given owner/group/other bits."""
    if not info or not info.get("exists") or not info.get("is_dir", True):
        return False
    mode = info.get("mode")
    if mode is None:
        return False
    mode = int(mode)
    if info.get("owner") == user_name:
        return bool(mode & 0o100)
    if info.get("group") in set(group_names or []):
        return bool(mode & 0o010)
    return bool(mode & 0o001)


def check_object_identities(items):
    """items: [(path, info)] — same (st_dev, st_ino) for distinct paths is an alias."""
    seen = {}
    for path, info in items:
        if not info or not info.get("exists"):
            continue
        dev, ino = info.get("dev", info.get("st_dev")), info.get("ino", info.get("st_ino"))
        if dev is None or ino is None:
            continue
        key = (dev, ino)
        if key in seen and seen[key] != path:
            return Check("object-identity", FAIL,
                         f"{path} and {seen[key]} share the same filesystem object (dev/ino alias, bind or hard link)",
                         rem("Use distinct filesystem objects for cluster directories, the socket parent and service roots"))
        seen[key] = path
    return Check("object-identity", PASS, "cluster and service objects are distinct filesystem objects", "")


def ancestors_of(path):
    parts = [c for c in path.split("/") if c]
    out, cur = ["/"], ""
    for part in parts:
        cur += "/" + part
        out.append(cur)
    return out


def artifact_check(name, path, info, content, expected):
    """absent=fresh PASS; verified=matches+protected; otherwise foreign FAIL."""
    if info is None or not info.get("exists"):
        return Check(f"registration:{name}", PASS, f"{path} is absent (fresh host; no registration yet)", "")
    issues = []
    if info.get("is_symlink"):
        issues.append("is a symlink")
    if not info.get("is_file", True):
        issues.append("is not a regular file")
    if info.get("nlink") not in (None, 1):
        issues.append(f"hard-link count {info.get('nlink')} != 1")
    if info.get("ancestors_safe") is False:
        issues.append("an ancestor is unsafe (symlink, non-root owner or writable by others)")
    acl = _acl_issue(info)
    if acl:
        issues.append(acl)
    if expected is not None and content is not None and content != expected:
        issues.append("bytes differ from Arxcovo's expected template (foreign registration)")
    if expected is None or content is None:
        issues.append("content could not be verified against Arxcovo's template (unverified)")
    if issues:
        return Check(f"registration:{name}", FAIL, f"{path}: " + "; ".join(issues),
                     rem(f"Inspect the conflicting registration at {path} before running service install; do not take it over"))
    return Check(f"registration:{name}", PASS, f"{path} is verified against Arxcovo's template and protected", "")


def expected_template(filename):
    """Packaging template bytes shipped beside this script, or None."""
    try:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for sub in ("packaging/linux", "packaging/macos"):
            candidate = os.path.join(root, sub, filename)
            if os.path.isfile(candidate):
                with open(candidate, "rb") as fh:
                    return fh.read(OUTPUT_CAP + 1)[:OUTPUT_CAP]
    except Exception:
        return None
    return None


# ---------- bounded trusted subprocess ----------
def trusted_path(name):
    for candidate in TRUSTED.get(name, []):
        try:
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                return candidate
        except OSError:
            continue
    return None


def run_bounded(argv, cap=OUTPUT_CAP, timeout=10):
    """Return (state, bytes): state ok|unavailable. Bounded bytes + time."""
    if not argv or not argv[0] or not os.path.isfile(argv[0]):
        return "unavailable", b""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception:
        return "unavailable", b""
    try:
        out, _err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.communicate(timeout=5)
        except Exception:
            pass
        return "unavailable", b""
    except Exception:
        return "unavailable", b""
    if proc.returncode != 0:
        return "unavailable", b""
    if out is None:
        return "unavailable", b""
    return "ok", out[:cap]


class RealProbe:
    def platform_name(self):
        if sys.platform == "darwin":
            return "macos"
        if sys.platform.startswith("linux"):
            return "linux"
        return sys.platform

    def arch(self):
        return _platform.machine()

    def systemd_version_text(self):
        exe = trusted_path("systemctl")
        if not exe:
            return None
        state, out = run_bounded([exe, "--version"], cap=4096, timeout=10)
        if state != "ok":
            return None
        return out.decode("utf-8", "replace")

    def launchctl_present(self):
        exe = trusted_path("launchctl")
        return exe is not None and os.path.isfile(exe)

    def file_info_metadata(self, path):
        """lstat-only metadata for dry-run: no ACL, no UID/GID name lookups."""
        try:
            st = os.lstat(path)
        except OSError:
            return {"exists": False}
        import stat as _s
        return {"exists": True, "is_symlink": _s.S_ISLNK(st.st_mode), "is_dir": _s.S_ISDIR(st.st_mode),
                "is_file": _s.S_ISREG(st.st_mode), "mode": _s.S_IMODE(st.st_mode),
                "dev": st.st_dev, "ino": st.st_ino, "nlink": st.st_nlink, "uid": st.st_uid, "gid": st.st_gid}

    def file_info(self, path):
        info = self.file_info_metadata(path)
        if not info.get("exists"):
            return info
        try:
            import pwd
            info["owner"] = pwd.getpwuid(info["uid"]).pw_name
        except Exception:
            info["owner"] = str(info["uid"])
        try:
            import grp
            info["group"] = grp.getgrgid(info["gid"]).gr_name
        except Exception:
            info["group"] = str(info["gid"])
        state = self._acl_state(path)
        info["acl_state"] = state
        info["has_acl"] = (state == "present")
        return info

    def _acl_state(self, path):
        try:
            if sys.platform.startswith("linux"):
                listxattr = getattr(os, "listxattr", None)
                if listxattr is not None:
                    try:
                        attrs = listxattr(path, follow_symlinks=False)
                    except TypeError:
                        try:
                            attrs = listxattr(path)
                        except OSError:
                            return "unavailable"
                    except OSError:
                        return "unavailable"
                    if any(a in attrs for a in ("system.posix_acl_access", "system.posix_acl_default")):
                        return "present"
                    return "absent"
                exe = trusted_path("getfacl")
                if not exe:
                    return "unavailable"
                state, out = run_bounded([exe, "-cp", "--", path], cap=OUTPUT_CAP, timeout=10)
                if state != "ok":
                    return "unavailable"
                for line in out.decode("utf-8", "replace").splitlines():
                    if line.startswith("default:") or line.startswith("mask::"):
                        return "present"
                    parts = line.split(":")
                    if line.startswith(("user:", "group:")) and len(parts) >= 3 and parts[1]:
                        return "present"
                return "absent"
            if sys.platform == "darwin":
                exe = trusted_path("ls")
                if not exe:
                    return "unavailable"
                state, out = run_bounded([exe, "-lde", "--", path], cap=OUTPUT_CAP, timeout=10)
                if state != "ok":
                    return "unavailable"
                for line in out.decode("utf-8", "replace").splitlines():
                    stripped = line.strip()
                    if stripped and stripped[0].isdigit() and ":" in stripped:
                        return "present"
                    if len(line) > 10 and line[10] == "+":
                        return "present"
                return "absent"
        except Exception:
            return "unavailable"
        return "unavailable"

    def read_artifact(self, path):
        info = self.file_info(path)
        if not info.get("exists"):
            return info, None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return info, None
        try:
            st = os.fstat(fd)
            import stat as _s
            if not _s.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > OUTPUT_CAP:
                return info, None
            chunks, total = [], 0
            while total <= OUTPUT_CAP:
                chunk = os.read(fd, min(8192, OUTPUT_CAP + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            content = b"".join(chunks)
            return info, (None if len(content) > OUTPUT_CAP else content)
        finally:
            os.close(fd)

    def _ancestors_safe(self, path):
        cur = ""
        for part in [c for c in path.split("/") if c][:-1]:
            cur += "/" + part
            try:
                st = os.lstat(cur)
            except OSError:
                return False
            import stat as _s
            if _s.S_ISLNK(st.st_mode) or st.st_uid != 0:
                return False
            mode = _s.S_IMODE(st.st_mode)
            if mode & 0o022 and not (mode & 0o1000 and st.st_uid == 0):
                return False
        return True

    def artifact_info(self, path):
        info, content = self.read_artifact(path)
        if info.get("exists"):
            info["ancestors_safe"] = self._ancestors_safe(path)
        return info, content

    def account(self, name):
        try:
            import pwd, grp
            pw = pwd.getpwnam(name)
        except Exception:
            return None
        result = {"name": name, "uid": pw.pw_uid, "gid": pw.pw_gid, "home": pw.pw_dir,
                  "shell": pw.pw_shell, "groups": [], "group_gids": [], "groups_known": True,
                  "primary_group": None}
        try:
            result["primary_group"] = grp.getgrgid(pw.pw_gid).gr_name
        except Exception:
            pass
        try:
            gids = os.getgrouplist(name, pw.pw_gid)  # type: ignore[attr-defined]
        except Exception:
            result["groups_known"] = False
            return result
        result["group_gids"] = list(gids)
        for g in gids:
            try:
                result["groups"].append(grp.getgrgid(g).gr_name)
            except Exception:
                pass
        return result

    def group_exists(self, name):
        try:
            import grp
            grp.getgrnam(name)
            return True
        except Exception:
            return False

    def group_gid(self, name):
        try:
            import grp
            return grp.getgrnam(name).gr_gid
        except Exception:
            return None

    def interface_cidrs(self):
        cidrs = []
        try:
            if sys.platform.startswith("linux"):
                exe = trusted_path("ip")
                if not exe:
                    return []
                for family in ("inet", "inet6"):
                    state, out = run_bounded([exe, "-o", "-f", family, "addr", "show"], cap=OUTPUT_CAP, timeout=10)
                    if state != "ok":
                        continue
                    for line in out.decode("utf-8", "replace").splitlines():
                        m = re.search(r"inet6?\s+([0-9a-fA-F.:]+/\d+)", line)
                        if m:
                            cidrs.append({"cidr": m.group(1), "up": True})
                return cidrs
            if sys.platform == "darwin":
                exe = trusted_path("ifconfig")
                if not exe:
                    return []
                state, out = run_bounded([exe], cap=OUTPUT_CAP, timeout=10)
                if state != "ok":
                    return []
                text = out.decode("utf-8", "replace")
                for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", text):
                    prefix = bin(int(m.group(2), 16)).count("1")
                    cidrs.append({"cidr": f"{m.group(1)}/{prefix}", "up": True})
        except Exception:
            return []
        return cidrs

    def dir_reachable(self, path):
        return os.path.isdir(path) and os.access(path, os.R_OK | os.X_OK)


def _probe_artifact(probe, path, template_name):
    expected = expected_template(template_name)
    fn = getattr(probe, "artifact_info", None)
    if callable(fn):
        try:
            info, content = fn(path)
            return info, content, expected
        except Exception:
            pass
    info = dict(probe.file_info(path) or {})
    content = info.pop("content", None)
    if isinstance(content, str):
        content = content.encode()
    return info, content, expected


def run_checks(args, probe):
    checks = []
    host = probe.platform_name()
    if host in ("win32", "windows", "Windows") and args.platform in ("linux", "macos"):
        checks.append(Check("platform", FAIL,
                            "explicit --platform does not match this Windows host; refusing before touching Unix paths (unit tests with injected probes are exempt)",
                            rem("Run the preflight natively on the Linux host or Mac mini")))
        return host, checks
    plat = args.platform if args.platform in ("linux", "macos") else host
    dry = bool(args.dry_run_host)
    if args.daemon_account != DAEMON_ACCOUNT:
        checks.append(Check("daemon-account", FAIL,
                            f"daemon account is fixed to {DAEMON_ACCOUNT}; arbitrary --daemon-account overrides are refused",
                            rem(f"Use the fixed daemon account {DAEMON_ACCOUNT}")))
    if plat == "macos" and args.mode == "cluster":
        checks.append(Check("cluster-mode", FAIL,
                            "cluster mode is Linux-only; macOS refuses cluster service settings",
                            rem("Use --mode basic on macOS; run cluster mode only on the Linux host")))
        return plat, checks
    if plat not in ("linux", "macos"):
        checks.append(Check("os", FAIL, f"unsupported platform {plat!r}; expected linux or macos",
                            rem("Run this preflight on the Linux host or the Mac mini")))
        return plat, checks
    arch = probe.arch() or ""
    if plat == "macos":
        checks.append(Check("arch", PASS, "Apple Silicon (arm64) Mac", "") if arch.lower() == "arm64"
                      else Check("arch", WARN, f"macOS architecture is {arch}, expected arm64 (Apple Silicon)", rem("Note the architecture; the Mac mini target is Apple Silicon")))
    else:
        checks.append(Check("arch", PASS, "x86_64 Linux host", "") if arch.lower() in ("x86_64", "amd64")
                      else Check("arch", WARN, f"Linux architecture is {arch}, expected x86_64", rem("Note the architecture; the Linux target is x86_64")))
    checks.append(Check("os", PASS, f"platform {plat}", ""))
    if plat == "linux":
        status, detail = systemd_status(probe.systemd_version_text())
        checks.append(Check("systemd", status, detail,
                            "" if status == PASS else rem("Upgrade to systemd 254 or newer (systemctl --version must show 254+)")))
    else:
        present = probe.launchctl_present()
        checks.append(Check("launchctl", PASS, "launchctl is available", "") if present
                      else Check("launchctl", FAIL, "launchctl unavailable at a trusted native path", rem("Confirm launchctl is available on macOS")))
    if dry:
        meta = getattr(probe, "file_info_metadata", None)
        foreign = [LINUX_BINARY, LINUX_UNIT] if plat == "linux" else [MAC_BINARY, MAC_PLIST]
        for p in foreign:
            info = meta(p) if callable(meta) else probe.file_info(p)
            if info and info.get("exists"):
                checks.append(Check("foreign-file", WARN, "a file already exists at a fixed Arxcovo path; inspect it before install",
                                    rem("Inspect any existing file at the fixed path before running service install")))
            else:
                checks.append(Check("foreign-file", PASS, "no conflicting file at a fixed Arxcovo path", ""))
        roots = ["/etc", "/var/lib"] if plat == "linux" else ["/Library/Application Support", "/Library/LaunchDaemons"]
        for r in roots:
            ok = probe.dir_reachable(r)
            checks.append(Check("reachability", PASS if ok else FAIL,
                                "system root reachable" if ok else "system root not reachable",
                                "" if ok else rem(f"Confirm {r} exists and is readable")))
        return plat, checks

    if plat == "linux":
        checks.append(check_file(LINUX_BINARY, probe.file_info(LINUX_BINARY),
                                 expected_mode=0o755, expected_owner="root", expected_group="root"))
        for name_label, path, tmpl in (("unit", LINUX_UNIT, "arxd.service"),
                                       ("drop-in", LINUX_DROPIN, "50-arxcovo-standard-rights.conf")):
            info, content, expected = _probe_artifact(probe, path, tmpl)
            checks.append(artifact_check(name_label, path, info, content, expected))
    else:
        checks.append(check_dir(MAC_SUPPORT, probe.file_info(MAC_SUPPORT),
                                expected_mode=0o755, expected_owner="root", expected_group="wheel"))
        checks.append(check_file(MAC_BINARY, probe.file_info(MAC_BINARY),
                                 expected_mode=0o755, expected_owner="root", expected_group="wheel"))
        checks.append(check_file(MAC_PLIST, probe.file_info(MAC_PLIST),
                                 expected_mode=0o644, expected_owner="root", expected_group="wheel"))
        info, content, expected = _probe_artifact(probe, MAC_PLIST, "com.arxcovo.arxd.plist")
        checks.append(artifact_check("plist", MAC_PLIST, info, content, expected))
    checks.append(Check("manager-state", WARN,
                        "loaded systemd/launchd manager state is unchecked (unverified until `arxd service status`); private config/state beyond the registrations above also remains unchecked here",
                        rem("After install, verify with arxd service status")))

    build_acct = probe.account(args.build_account)
    checks.append(check_account(args.build_account, build_acct, platform_name=plat, kind="build",
                                control_group=args.control_group, mode=args.mode))
    checks.append(Check("sudoers-manual", WARN,
                        "no sudoers/sudo rule for the build account was NOT verified by this preflight; manual check required",
                        rem("Manually confirm the build account has no sudoers rule")))
    client_acct = None
    if args.client_account:
        client_acct = probe.account(args.client_account)
        checks.append(check_account(args.client_account, client_acct, platform_name=plat, kind="client",
                                    control_group=args.control_group, mode=args.mode))
    else:
        checks.append(Check("account:client", WARN, "no --client-account supplied; client account was not checked",
                            rem("Re-run with --client-account <your-login>")))

    daemon_acct = operator_acct = None
    control_path = f"{CLUSTER_LIB}/control"
    if args.mode == "cluster" and plat == "linux":
        daemon_acct = probe.account(DAEMON_ACCOUNT)
        checks.append(check_account(DAEMON_ACCOUNT, daemon_acct, platform_name=plat, kind="daemon",
                                    control_group=args.control_group, mode=args.mode))
        operator_acct = probe.account(args.operator_account)
        checks.append(check_account(args.operator_account, operator_acct, platform_name=plat, kind="operator",
                                    control_group=args.control_group, mode=args.mode))
        if not probe.group_exists(args.control_group):
            checks.append(Check(f"group:{args.control_group}", FAIL, f"control group {args.control_group} was not found",
                                rem(f"Create the control group {args.control_group}")))
        else:
            checks.append(Check(f"group:{args.control_group}", PASS, f"control group {args.control_group} exists", ""))
        pairs = [(args.build_account, build_acct), (args.client_account, client_acct),
                 (args.operator_account, operator_acct), (DAEMON_ACCOUNT, daemon_acct)]
        checks.append(check_distinct_accounts([(n, a) for n, a in pairs if n]))
        checks.append(check_dir(CLUSTER_ETC, probe.file_info(CLUSTER_ETC),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        checks.append(check_dir(CLUSTER_LIB, probe.file_info(CLUSTER_LIB),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        cluster_paths = [CLUSTER_ETC, CLUSTER_LIB]
        for sub in CLUSTER_PRIVATE:
            p = f"{CLUSTER_LIB}/{sub}"
            cluster_paths.append(p)
            checks.append(check_dir(p, probe.file_info(p), expected_mode=0o700,
                                    expected_owner=DAEMON_ACCOUNT, expected_group=DAEMON_ACCOUNT))
        cluster_paths.append(control_path)
        checks.append(check_dir(control_path, probe.file_info(control_path),
                                expected_mode=0o2710, expected_owner=DAEMON_ACCOUNT,
                                expected_group=args.control_group))
        items = [(p, probe.file_info(p)) for p in cluster_paths]
        for svc in ("/etc/arxcovo", "/var/lib/arxcovo", "/home"):
            items.append((svc, probe.file_info(svc)))
        checks.append(check_object_identities(items))
        overlap_found = False
        for base in (CLUSTER_ETC, CLUSTER_LIB):
            for forbidden in ("/home", "/etc/arxcovo", "/var/lib/arxcovo"):
                if paths_overlap(base, forbidden):
                    overlap_found = True
                    checks.append(Check("disjoint", FAIL, f"{base} overlaps {forbidden}",
                                        rem("Keep cluster paths disjoint from /home, /etc/arxcovo and /var/lib/arxcovo")))
        if not overlap_found:
            checks.append(Check("disjoint", PASS, "cluster paths are disjoint from /home, /etc/arxcovo and /var/lib/arxcovo", ""))

    if args.owner_socket:
        ok, detail = validate_owner_socket(args.owner_socket)
        checks.append(Check("owner-socket", PASS if ok else FAIL, detail,
                            "" if ok else rem("Use an owner socket of at most 100 bytes, charset A-Z a-z 0-9 / _ - ., not directly under /")))
        if ok and args.mode == "cluster" and plat == "linux":
            parent = socket_parent(args.owner_socket)
            checks.append(check_dir(parent, probe.file_info(parent), expected_mode=0o2710,
                                    expected_owner=DAEMON_ACCOUNT, expected_group=args.control_group))
            for sub in CLUSTER_PRIVATE:
                ws = f"{CLUSTER_LIB}/{sub}"
                if parent != control_path and paths_overlap(parent, ws):
                    checks.append(Check("disjoint-socket", FAIL,
                                        "owner socket parent nests inside a cluster private/workspace directory",
                                        rem("Place the owner socket under the 2710 control directory, not inside workspace or private directories")))
            for anc in ancestors_of(parent):
                if anc == "/":
                    continue
                info = probe.file_info(anc)
                if not info or not info.get("exists"):
                    checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc} of the owner socket is missing",
                                        rem("Create every ancestor of the owner socket as a real directory")))
                    continue
                if info.get("is_symlink"):
                    checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc} of the owner socket is a symlink",
                                        rem(f"Remove the symlink ancestor {anc}")))
                    continue
                acl = _acl_issue(info)
                if acl:
                    checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc}: {acl}", rem(f"Remove ACLs from {anc}")))
                    continue
                daemon_groups = [daemon_acct.get("primary_group")] if daemon_acct and daemon_acct.get("primary_group") else [DAEMON_ACCOUNT]
                op_groups = list(operator_acct.get("groups") or []) if operator_acct else []
                if daemon_acct is not None and not searchable(info, DAEMON_ACCOUNT, daemon_groups):
                    checks.append(Check("ancestor-search:daemon", FAIL,
                                        f"daemon {DAEMON_ACCOUNT} (primary group only) cannot search an ancestor of the owner socket",
                                        rem("Grant the daemon search permission on every ancestor of the control directory")))
                if operator_acct is not None and not searchable(info, args.operator_account, op_groups):
                    checks.append(Check("ancestor-search:operator", FAIL,
                                        f"operator {args.operator_account} (with {args.control_group}) cannot search an ancestor of the owner socket",
                                        rem("Grant the operator search permission on every ancestor of the control directory")))
            sock_items = [(parent, probe.file_info(parent)),
                          (f"{CLUSTER_LIB}/workspace", probe.file_info(f"{CLUSTER_LIB}/workspace")),
                          ("/etc/arxcovo", probe.file_info("/etc/arxcovo")),
                          ("/var/lib/arxcovo", probe.file_info("/var/lib/arxcovo"))]
            checks.append(check_object_identities(sock_items))
    elif args.mode == "cluster":
        checks.append(Check("owner-socket", WARN, "no --owner-socket supplied; socket path was not checked",
                            rem("Re-run with --owner-socket /var/lib/arxcovo-cluster/control/owner.sock")))

    is_cluster = (args.mode == "cluster" and plat == "linux")
    if is_cluster and args.role == "founder" and args.issuer_ip:
        checks.append(Check("issuer-role", FAIL, "a founder must not supply --issuer-ip",
                            rem("Remove --issuer-ip for --role founder")))
    if is_cluster and args.role == "joiner":
        if not args.issuer_ip:
            checks.append(Check("issuer-required", FAIL, "joiner requires --issuer-ip (founder peer address); it was omitted",
                                rem("Re-run joiner with --issuer-ip <founder-lan-ip>")))
        if not args.peer_ip:
            checks.append(Check("peer-required", FAIL, "joiner requires --peer-ip (this host LAN address); it was omitted",
                                rem("Re-run joiner with --peer-ip <this-host-lan-ip>")))
    peer_iface = None
    if args.peer_ip:
        if not is_private_ip(args.peer_ip):
            checks.append(Check("peer-ip", FAIL, "peer IP is invalid, scoped, or not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                                rem("Pick a LAN address that is RFC1918, 100.64.0.0/10 or IPv6 ULA for --peer-ip")))
        else:
            checks.append(Check("peer-ip", PASS, "peer IP is private/CGNAT/ULA", ""))
            iface, err = select_peer_interface(args.peer_ip, probe.interface_cidrs())
            if iface is None:
                checks.append(Check("peer-interface", FAIL, err or "peer IP is not on an up local interface",
                                    rem("Use a peer address assigned to an up local interface")))
            else:
                peer_iface = iface
                checks.append(Check("peer-interface", PASS, "peer IP is assigned to an up local interface", ""))
    if args.issuer_ip and not (is_cluster and args.role == "founder"):
        if not is_private_ip(args.issuer_ip):
            checks.append(Check("issuer-ip", FAIL, "issuer IP is invalid, scoped, or not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                                rem("Use the founder LAN address for --issuer-ip")))
        elif args.role == "joiner":
            if peer_iface is not None:
                status, detail = issuer_for_peer(args.issuer_ip, peer_iface)
                checks.append(Check("issuer-subnet", status, detail,
                                    "" if status == PASS else rem("Joiner and founder must share the selected peer interface subnet; a /32 Tailscale interface cannot contain a distinct founder address")))
            elif args.peer_ip:
                checks.append(Check("issuer-subnet", FAIL, "issuer subnet cannot be verified because the peer interface was not selected",
                                    rem("Fix --peer-ip to an up local interface first")))
            else:
                status, detail = issuer_in_subnet(args.issuer_ip, probe.interface_cidrs())
                checks.append(Check("issuer-subnet", status, detail,
                                    "" if status == PASS else rem("Joiner and founder must share one LAN subnet")))
        else:
            checks.append(Check("issuer-ip", PASS, "issuer IP is private/CGNAT/ULA", ""))
    if args.peer_ip or args.issuer_ip:
        checks.append(Check("endpoint-ports", WARN,
                            "peer/enrollment ports are outside preflight input and remain unchecked",
                            rem("Confirm peer and enrollment ports separately")))
    return plat, checks


class SanitizedParser(argparse.ArgumentParser):
    sanitize = False

    def error(self, message):
        if self.sanitize:
            sys.stderr.write("preflight: invalid-arguments\n")
            raise SystemExit(2)
        super().error(message)


def build_parser(sanitize=False):
    p = SanitizedParser(description="Read-only host onboarding preflight (see docs/host-onboarding.md)")
    p.sanitize = sanitize
    p.add_argument("--platform", choices=["auto", "linux", "macos"], default="auto")
    p.add_argument("--mode", choices=["basic", "cluster"], default="basic")
    p.add_argument("--role", choices=["founder", "joiner"], default="founder")
    p.add_argument("--build-account", default="arxcovo")
    p.add_argument("--client-account", default=None)
    p.add_argument("--operator-account", default="arxd-operator")
    p.add_argument("--control-group", default="arxd-control")
    p.add_argument("--daemon-account", default=DAEMON_ACCOUNT,
                   help="fixed to arxd-cluster; any other value is refused")
    p.add_argument("--peer-ip", default=None)
    p.add_argument("--issuer-ip", default=None)
    p.add_argument("--owner-socket", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--dry-run-host", action="store_true")
    return p


def main(argv=None, probe=None):
    raw = list(argv) if argv is not None else list(sys.argv[1:])
    sanitize = "--dry-run-host" in raw
    args = build_parser(sanitize=sanitize).parse_args(raw)
    probe = probe or RealProbe()
    plat, checks = run_checks(args, probe)
    summary = {PASS: 0, WARN: 0, FAIL: 0}
    for c in checks:
        summary[c.status] = summary.get(c.status, 0) + 1
    ok = summary.get(FAIL, 0) == 0
    if args.json:
        payload = {"platform": plat, "mode": args.mode, "role": args.role,
                   "dry_run_host": bool(args.dry_run_host), "ok": ok,
                   "summary": {"pass": summary.get(PASS, 0), "warn": summary.get(WARN, 0), "fail": summary.get(FAIL, 0)},
                   "checks": [c.to_dict() for c in checks]}
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for c in checks:
            line = f"{c.status} {c.name}: {c.detail}"
            if c.remediation and c.status != PASS:
                line += f" -- {c.remediation}"
            sys.stdout.write(line + "\n")
        sys.stdout.write(f"summary: pass={summary.get(PASS,0)} warn={summary.get(WARN,0)} fail={summary.get(FAIL,0)}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
