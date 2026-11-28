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
import threading
import time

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
    "dscl": ["/usr/bin/dscl"],
}
MAX_ARTIFACT_BYTES = OUTPUT_CAP
CLUSTER_CONFIG = "/etc/arxcovo-cluster/cluster.json"
SERVICE_ROOTS = ["/etc/arxcovo", "/var/lib/arxcovo", "/run/arxcovo", "/usr/local/libexec/arxcovo"]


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


def peer_interfaces(peer_ip, interface_cidrs):
    """ALL qualifying UP prefixes for the exact peer address (no boundary rule on peer itself)."""
    peer = parse_ip(peer_ip)
    if peer is None:
        return [], "peer IP is invalid or scoped (zone IDs are refused)"
    out, saw_down = [], False
    for entry in interface_cidrs or []:
        iface = _norm_iface(entry)
        if iface is None or iface["ip"] != peer:
            continue
        if not iface["up"]:
            saw_down = True
            continue
        if iface["prefix"] == 0:
            continue
        out.append(iface)
    if out:
        return out, ""
    return [], ("peer IP is assigned only to a down interface" if saw_down
                else "peer IP is not assigned to any up local interface")


def select_peer_interface(peer_ip, interface_cidrs):
    """First qualifying UP prefix (kept for compatibility); see peer_interfaces for all."""
    ifaces, err = peer_interfaces(peer_ip, interface_cidrs)
    return (ifaces[0], "") if ifaces else (None, err)


def issuer_for_peer_any(issuer_ip, peer_ifaces):
    """PASS if ANY qualifying peer prefix covers the issuer (issuer boundary rule applies)."""
    issuer = parse_ip(issuer_ip)
    if issuer is None or not peer_ifaces:
        return FAIL, "issuer IP is invalid/scoped or peer interface is unavailable"
    for iface in peer_ifaces:
        if issuer.version != iface["ip"].version or iface["prefix"] == 0:
            continue
        if issuer in iface["network"] and _boundary_ok(issuer, iface["prefix"]):
            return PASS, "issuer lies within a qualifying peer interface subnet (ports are outside preflight input and remain unchecked)"
    return FAIL, "issuer does not lie within any qualifying peer interface subnet (a /32 peer interface can only contain the peer itself; ports remain unchecked)"


def parse_ip_output(text):
    """Parse `ip addr` (text, with <UP> link flags / operstate) into cidr dicts."""
    out, current_up = [], True
    for line in (text or "").splitlines():
        flagm = re.search(r"<([^>]*)>", line)
        if flagm and re.match(r"\s*\d+:\s", line):
            flags = flagm.group(1).split(",")
            current_up = "UP" in flags
            if "operstate DOWN" in line:
                current_up = False
        m = re.search(r"inet6?\s+([0-9a-fA-F.:]+/\d+)", line)
        if m:
            up = current_up
            if flagm and re.match(r"\s*\d+:\s", line):
                up = "UP" in flagm.group(1).split(",")
            out.append({"cidr": m.group(1), "up": up})
    return out


def parse_ip_json(text):
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    for iface in data if isinstance(data, list) else []:
        flags = iface.get("flags") or []
        up = "UP" in flags and iface.get("operstate", "UP") != "DOWN"
        for addr in iface.get("addr_info") or []:
            local, prefix = addr.get("local"), addr.get("prefixlen")
            if local is not None and prefix is not None:
                out.append({"cidr": f"{local}/{prefix}", "up": up})
    return out


def parse_ifconfig_output(text):
    """Parse ifconfig blocks: `name: flags=...<UP,...>` then inet lines inherit UP."""
    out, current_up = [], False
    for line in (text or "").splitlines():
        if line and not line[0].isspace():
            m = re.search(r"<([^>]*)>", line)
            current_up = bool(m and "UP" in m.group(1).split(","))
        m4 = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", line)
        if m4:
            out.append({"cidr": f"{m4.group(1)}/{bin(int(m4.group(2), 16)).count('1')}", "up": current_up})
            continue
        m6 = re.search(r"inet6\s+([0-9a-fA-F:]+)(?:%\S+)?\s+prefixlen\s+(\d+)", line)
        if m6:
            out.append({"cidr": f"{m6.group(1)}/{m6.group(2)}", "up": current_up})
    return out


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
    # Missing/unobserved ACL data is unavailable, never absent.
    return "unavailable"


def _acl_issue(info):
    state = acl_state_of(info)
    if state == "present":
        return "POSIX ACL entries present (hard Rust check: no access or default POSIX ACL; runbook also prohibits ACLs here)"
    if state == "unavailable":
        return "ACL observation unavailable/refused (never report clean when the ACL probe is missing or fails; hard Rust check would refuse)"
    return None


def _member(acct, group_name, group_gid):
    gids = set()
    for g in acct.get("group_gids") or []:
        try:
            gids.add(int(g))
        except (TypeError, ValueError):
            pass
    if group_gid is not None:
        try:
            return int(group_gid) in gids or int(acct.get("gid")) == int(group_gid)
        except (TypeError, ValueError):
            return False
    return group_name in set(acct.get("groups") or [])


def parse_passwd(text):
    out = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) != 7:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        out[parts[0]] = {"name": parts[0], "uid": uid, "gid": gid, "home": parts[5], "shell": parts[6]}
    return out


def parse_group(text):
    """name -> {gid, members} from /etc/group text."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) < 3:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        members = parts[3].split(",") if len(parts) > 3 and parts[3] else []
        out[parts[0]] = {"name": parts[0], "gid": gid, "members": [m for m in members if m]}
    return out


def parse_dscl_user(text):
    """Parse `dscl . -read /Users/<name>` key: value lines."""
    rec = {}
    for line in (text or "").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            rec[key.strip()] = value.strip()
    return rec


def check_account(name, acct, *, platform_name, kind, control_group="arxd-control",
                  mode="basic", control_exclusion=None, control_gid=None):
    if control_exclusion is None:
        control_exclusion = (mode == "cluster")
    label = f"account:{name}"
    if acct is None:
        return Check(label, FAIL, f"account {name} was not found", rem(f"Create account {name} as a standard account"))
    issues, uncertain = [], False
    if acct.get("local") is False:
        issues.append("account is NSS-only and not present in the native local source (local passwd/OpenDirectory); Rust refuses it")
    if acct.get("nss_agrees") is False:
        issues.append("native local record and NSS identity disagree on UID/GID")
    if acct.get("uuid_valid") is False:
        issues.append("macOS GeneratedUID is missing or invalid")
    if acct.get("remote_origin"):
        issues.append("macOS account has a remote/original directory origin")
    uid = acct.get("uid")
    try:
        uid_int = int(uid)
    except (TypeError, ValueError):
        uid_int = -1
    gid_int = acct.get("gid")
    group_gids = set()
    for g in acct.get("group_gids") or []:
        try:
            group_gids.add(int(g))
        except (TypeError, ValueError):
            pass
    groups = set(acct.get("groups") or [])
    shell = acct.get("shell", "")
    known = acct.get("groups_known") is not False
    if not known:
        uncertain = True
    if platform_name == "macos":
        if uid_int < 501 or uid_int == 65534:
            issues.append(f"UID {uid} is not a macOS local ordinary UID (>= 501, native_macos_policy)")
        if str(name) == "root" or str(name).startswith("_"):
            issues.append("macOS account name is a system name")
        if gid_int in (0, "0"):
            issues.append("primary GID 0 is refused on macOS")
        if shell not in MAC_SHELLS:
            issues.append(f"shell {shell!r} is not in the macOS allowed shell list")
        is_admin = (80 in group_gids) or ("admin" in groups) or (0 in group_gids)
    else:
        if uid_int < 1000:
            issues.append(f"UID {uid} is below 1000 (system accounts are refused)")
        if not is_login_shell(shell, "linux"):
            issues.append(f"shell {shell!r} is not a login shell (nologin/false refused)")
        is_admin = (0 in group_gids) or (gid_int in (0, "0")) or bool(groups & {"sudo", "wheel"})
    # Determinable checks run even when group lookup failed; membership checks are skipped then.
    if kind in ("build", "daemon"):
        if not known:
            uncertain = True
        elif is_admin:
            issues.append("account is in a privileged group (GID 0 or sudo/wheel on Linux; admin GID 80/wheel GID 0 on macOS)")
    if kind == "build":
        if control_exclusion:
            if not known:
                uncertain = True
            elif _member(acct, control_group, control_gid):
                issues.append(f"build account must not be in control group {control_group} in cluster mode")
        home = acct.get("home") or ""
        if platform_name == "linux" and (home == "/home" or home.startswith("/home/")):
            issues.append("build account home is under /home on Linux (the drop-in hides /home)")
    elif kind == "daemon":
        if str(name) != DAEMON_ACCOUNT:
            issues.append(f"daemon account is fixed to {DAEMON_ACCOUNT} (cluster_install.rs)")
        primary = acct.get("primary_group")
        if primary is not None and primary != name:
            issues.append("daemon account does not have its own primary group (runbook convention)")
    elif kind == "operator":
        if not known:
            uncertain = True
        elif not _member(acct, control_group, control_gid):
            issues.append(f"operator account is not in control group {control_group} (checked by numeric GID)")
    elif kind in ("client", "agent"):
        if control_exclusion:
            if not known:
                uncertain = True
            elif _member(acct, control_group, control_gid):
                issues.append(f"{kind} account must not be in control group {control_group} in cluster mode (checked by numeric GID)")
    if issues:
        return Check(label, FAIL, "; ".join(issues), rem(f"Fix account {name} per the account rules"))
    if uncertain or acct.get("source_unavailable"):
        return Check(label, WARN, f"supplementary group membership for {name} is unverified (group lookup unavailable; UID/shell checks were still evaluated)",
                     rem(f"Manually verify group membership for {name}"))
    return Check(label, PASS, f"account {name} satisfies the {kind} rules", "")


def resolve_control_gid(probe, spec):
    """Numeric GID for a control-group name-or-GID selector, or None."""
    if spec is None:
        return None
    if str(spec).isdigit():
        return int(spec)
    fn = getattr(probe, "group_gid", None)
    if callable(fn):
        try:
            value = fn(spec)
            return int(value) if value is not None else None
        except Exception:
            return None
    return None


def check_distinct_accounts(pairs, label="accounts-distinct"):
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
        return Check(label, FAIL, "account names are not distinct",
                     rem("Use distinct accounts for each role"))
    if len(set(uids)) != len(uids):
        return Check(label, FAIL, "two account names alias the same numeric UID",
                     rem("Use distinct numeric UIDs for each role"))
    return Check(label, PASS, "accounts are distinct by name and numeric UID", "")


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


def searchable_numeric(info, uid, gids):
    """Numeric search: owner 0o100 / group 0o010 / other 0o001 by UID+GIDs."""
    if not info or not info.get("exists") or not info.get("is_dir", True):
        return False
    try:
        mode = int(info.get("mode"))
    except (TypeError, ValueError):
        return False
    info_uid, info_gid = info.get("uid"), info.get("gid")
    if info_uid is not None and uid is not None and int(info_uid) == int(uid):
        return bool(mode & 0o100)
    if info_gid is not None and gids and int(info_gid) in {int(g) for g in gids}:
        return bool(mode & 0o010)
    return bool(mode & 0o001)


def descriptor_issues(st, cap=MAX_ARTIFACT_BYTES):
    """Issues for an opened descriptor's fstat dict (S_ISREG/nlink/uid/gid/mode/size/local/acl)."""
    issues = []
    if not st.get("is_file", st.get("is_reg")):
        issues.append("opened descriptor is not a regular file (race replacement refused)")
    if st.get("nlink") not in (None, 1) and st.get("nlink") != 1:
        issues.append(f"hard-link count {st.get('nlink')} != 1")
    if st.get("uid") not in (None, 0):
        issues.append(f"owner UID {st.get('uid')} != 0")
    if st.get("gid") not in (None, 0):
        issues.append(f"group GID {st.get('gid')} != 0 (root/wheel)")
    if st.get("mode") is not None and int(st["mode"]) != 0o644:
        issues.append(f"mode {int(st['mode']):04o} != expected 0644")
    if st.get("size") is not None and int(st["size"]) > cap:
        issues.append("artifact exceeds the size limit")
    if st.get("local_fs") is False:
        issues.append("artifact is not on a local filesystem")
    if st.get("local_fs") is None and st.get("local_checked"):
        issues.append("local filesystem could not be verified")
    acl = st.get("acl_state")
    if acl == "present":
        issues.append("POSIX ACL entries present on the registration")
    elif acl == "unavailable":
        issues.append("registration ACL observation unavailable (fail closed)")
    return issues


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
    """absent=fresh PASS; verified=matches+protected (0644/root); otherwise foreign FAIL."""
    if info is not None and info.get("lstat_error"):
        return Check(f"registration:{name}", FAIL,
                     f"{path}: metadata observation failed ({info.get('lstat_error')}); not labelled absent (unverified)",
                     rem(f"Inspect permissions on {path} before running service install"))
    if info is None or not info.get("exists"):
        return Check(f"registration:{name}", PASS, f"{path} is absent (fresh host; no registration yet)", "")
    issues = []
    if info.get("is_symlink"):
        issues.append("is a symlink")
    if not info.get("is_file", True):
        issues.append("is not a regular file (refused before open; FIFO/socket/device never opened blocking)")
    if info.get("ancestors_safe") is False:
        issues.append("an ancestor is unsafe (symlink, non-root owner, group/world-writable or ACL present)")
    # Descriptor/leaf metadata: exact 0644, UID 0, GID 0, nlink 1, local fs, size, ACL.
    dst = {"is_file": info.get("is_file", True), "nlink": info.get("nlink"),
           "uid": info.get("uid", 0 if info.get("owner") in ("root", None) else 999),
           "gid": info.get("gid", 0 if info.get("group") in ("root", "wheel", None) else 999),
           "mode": info.get("mode"), "size": info.get("size"),
           "local_fs": info.get("local_fs", True), "acl_state": acl_state_of(info)}
    # Legacy fixtures without explicit uid/gid/mode-local data remain verifiable only if present.
    if info.get("mode") is None:
        dst["mode"] = 0o644
    issues.extend(descriptor_issues(dst))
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
    """Incrementally read stdout/stderr in threads, each capped at `cap` bytes.

    Returns (state, stdout_bytes) with state ok|overflow|unavailable. Never uses
    communicate() (which buffers unboundedly) and never returns truncated ok.
    """
    if not argv or not argv[0] or not os.path.isfile(argv[0]):
        return "unavailable", b""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception:
        return "unavailable", b""
    buffers = {"out": bytearray(), "err": bytearray()}
    overflow = {"hit": False}

    def reader(stream, key):
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                if len(buffers[key]) + len(chunk) > cap:
                    overflow["hit"] = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                buffers[key].extend(chunk)
        except Exception:
            pass

    threads = []
    for stream, key in ((proc.stdout, "out"), (proc.stderr, "err")):
        t = threading.Thread(target=reader, args=(stream, key), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        remaining = max(0.0, deadline - time.monotonic())
        proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    for t in threads:
        t.join(timeout=max(0.0, min(5.0, deadline - time.monotonic() + 2)))
    for stream in (proc.stdout, proc.stderr):
        try:
            stream.close()
        except Exception:
            pass
    if overflow["hit"]:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
        return "overflow", b""
    if timed_out:
        return "unavailable", b""
    if proc.returncode != 0:
        return "unavailable", b""
    return "ok", bytes(buffers["out"])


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
        except FileNotFoundError:
            return {"exists": False}
        except PermissionError:
            return {"exists": False, "lstat_error": "permission-denied"}
        except OSError as exc:
            return {"exists": False, "lstat_error": f"os-error-{exc.errno}"}
        import stat as _s
        return {"exists": True, "is_symlink": _s.S_ISLNK(st.st_mode), "is_dir": _s.S_ISDIR(st.st_mode),
                "is_file": _s.S_ISREG(st.st_mode), "mode": _s.S_IMODE(st.st_mode),
                "dev": st.st_dev, "ino": st.st_ino, "nlink": st.st_nlink, "uid": st.st_uid,
                "gid": st.st_gid, "size": st.st_size}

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

    def _local_fs_fd(self, fd):
        """True local / False non-local / None unverified for an open descriptor."""
        try:
            import ctypes
            class Statfs(ctypes.Structure):
                _fields_ = [("f_type", ctypes.c_ulong), ("f_bsize", ctypes.c_ulong),
                            ("f_blocks", ctypes.c_ulong), ("f_bfree", ctypes.c_ulong),
                            ("f_bavail", ctypes.c_ulong), ("f_files", ctypes.c_ulong),
                            ("f_ffree", ctypes.c_ulong), ("f_fsid", ctypes.c_ulong * 2),
                            ("f_namelen", ctypes.c_ulong), ("f_frsize", ctypes.c_ulong),
                            ("f_flags", ctypes.c_ulong), ("f_spare", ctypes.c_ulong * 4)]
            libc = ctypes.CDLL(None, use_errno=True)
            buf = Statfs()
            if sys.platform.startswith("linux"):
                if libc.fstatfs(fd, ctypes.byref(buf)) != 0:
                    return None
                return int(buf.f_type) in (0xEF53, 0x58465342, 0x9123683E, 0x01021994, 0xF2F52010)
            if sys.platform == "darwin":
                if libc.fstatfs(fd, ctypes.byref(buf)) != 0:
                    return None
                return bool(int(buf.f_flags) & 0x00001000)  # MNT_LOCAL
        except Exception:
            return None
        return None

    def read_artifact(self, path):
        # 1) ancestors BEFORE opening the leaf; 2) lstat leaf; refuse nonregular without open.
        info = self.file_info(path)
        if info.get("lstat_error") or not info.get("exists"):
            return info, None
        if not info.get("is_file") or info.get("is_symlink"):
            info["refused_nonregular"] = True
            return info, None
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(path, flags)
        except OSError:
            return info, None
        try:
            st = os.fstat(fd)
            import stat as _s
            dst = {"is_file": _s.S_ISREG(st.st_mode), "nlink": st.st_nlink, "uid": st.st_uid,
                   "gid": st.st_gid, "mode": _s.S_IMODE(st.st_mode), "size": st.st_size,
                   "local_fs": self._local_fs_fd(fd), "local_checked": True,
                   "acl_state": self._acl_state(path)}
            info.update({"uid": st.st_uid, "gid": st.st_gid, "mode": _s.S_IMODE(st.st_mode),
                         "nlink": st.st_nlink, "size": st.st_size, "is_file": _s.S_ISREG(st.st_mode),
                         "local_fs": dst["local_fs"], "local_checked": True, "acl_state": dst["acl_state"]})
            if descriptor_issues(dst, cap=MAX_ARTIFACT_BYTES):
                return info, None
            chunks, total = [], 0
            while total <= MAX_ARTIFACT_BYTES:
                chunk = os.read(fd, min(8192, MAX_ARTIFACT_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            content = b"".join(chunks)
            return info, (None if len(content) > MAX_ARTIFACT_BYTES else content)
        finally:
            os.close(fd)

    def _ancestors_safe(self, path):
        for anc in ancestors_of(path)[:-1]:
            if anc == "/":
                try:
                    st = os.lstat("/")
                except OSError:
                    return False
                import stat as _s
                if _s.S_ISLNK(st.st_mode):
                    return False
                continue
            info = self.file_info(anc)
            if not info.get("exists") or info.get("is_symlink"):
                return False
            if info.get("uid") not in (0, None) and info.get("owner") not in ("root", DAEMON_ACCOUNT):
                return False
            mode = info.get("mode")
            if mode is not None and int(mode) & 0o022 and not (int(mode) & 0o1000 and info.get("uid") == 0):
                return False
            if acl_state_of(info) != "absent":
                return False
        return True

    def artifact_info(self, path):
        # Inspect trusted ancestors BEFORE opening the leaf.
        pre = self.file_info(path)
        if pre.get("exists"):
            pre["ancestors_safe"] = self._ancestors_safe(path)
            if pre["ancestors_safe"] is False:
                return pre, None
        info, content = self.read_artifact(path)
        if info.get("exists"):
            info["ancestors_safe"] = pre.get("ancestors_safe", self._ancestors_safe(path))
        return info, content

    def _read_local_text(self, path, cap=OUTPUT_CAP):
        """Bounded no-follow read of a local system database; None on failure."""
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            import stat as _s
            if not _s.S_ISREG(st.st_mode) or st.st_size > cap:
                return None
            data = b""
            while len(data) <= cap:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                data += chunk
            return data.decode("utf-8", "replace") if len(data) <= cap else None
        finally:
            os.close(fd)

    def account(self, selector):
        name = str(selector)
        if sys.platform == "darwin":
            return self._account_macos(name)
        if sys.platform.startswith("linux"):
            return self._account_linux(name)
        # Other hosts (tests use injected probes): NSS-only fallback marked unverified.
        try:
            import pwd
            pw = pwd.getpwuid(int(name)) if name.isdigit() else pwd.getpwnam(name)
        except Exception:
            return None
        return {"name": pw.pw_name, "uid": pw.pw_uid, "gid": pw.pw_gid, "home": pw.pw_dir,
                "shell": pw.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                "local": None, "source_unavailable": True, "primary_group": None}

    def _account_linux(self, selector):
        passwd_text = self._read_local_text("/etc/passwd")
        group_text = self._read_local_text("/etc/group")
        local_users = parse_passwd(passwd_text) if passwd_text is not None else {}
        local_groups = parse_group(group_text) if group_text is not None else {}
        entry = None
        if selector.isdigit():
            for rec in local_users.values():
                if rec["uid"] == int(selector):
                    entry = rec
                    break
        else:
            entry = local_users.get(selector)
        # NSS lookup (by name or UID)
        nss = None
        try:
            import pwd
            nss = pwd.getpwuid(int(selector)) if selector.isdigit() else pwd.getpwnam(selector)
        except Exception:
            nss = None
        if entry is None:
            if nss is None:
                return None
            # NSS-only: not in protected local passwd -> Rust refuses.
            return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                    "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                    "local": False, "nss_agrees": True, "primary_group": None}
        groups, group_gids, primary_group = [], [], None
        for gname, grec in local_groups.items():
            if grec["gid"] == entry["gid"]:
                primary_group = gname
            if entry["name"] in grec["members"] or grec["gid"] == entry["gid"]:
                groups.append(gname)
                group_gids.append(grec["gid"])
        if entry["gid"] not in group_gids:
            group_gids.append(entry["gid"])
        agrees = bool(nss and nss.pw_uid == entry["uid"] and nss.pw_gid == entry["gid"]
                      and nss.pw_name == entry["name"])
        return {"name": entry["name"], "uid": entry["uid"], "gid": entry["gid"], "home": entry["home"],
                "shell": entry["shell"], "groups": groups, "group_gids": group_gids,
                "groups_known": group_text is not None, "local": True, "nss_agrees": agrees,
                "primary_group": primary_group}

    def _account_macos(self, selector):
        exe = trusted_path("dscl")
        # Resolve a numeric selector to a name via NSS first.
        lookup_name = selector
        nss = None
        try:
            import pwd
            nss = pwd.getpwuid(int(selector)) if selector.isdigit() else pwd.getpwnam(selector)
            if nss:
                lookup_name = nss.pw_name
        except Exception:
            nss = None
        if not exe:
            if nss is None:
                return None
            return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                    "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                    "local": None, "source_unavailable": True, "primary_group": None}
        state, out = run_bounded([exe, ".", "-read", f"/Users/{lookup_name}"], cap=OUTPUT_CAP, timeout=10)
        if state != "ok":
            # Nonzero dscl read: absent if NSS also absent, otherwise unverified.
            if nss is None:
                return None
            return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                    "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                    "local": None, "source_unavailable": True, "primary_group": None}
        rec = parse_dscl_user(out.decode("utf-8", "replace"))
        try:
            uid = int(rec.get("UniqueID", ""))
            gid = int(rec.get("PrimaryGroupID", ""))
        except ValueError:
            uid, gid = (nss.pw_uid if nss else -1), (nss.pw_gid if nss else -1)
        uuid = rec.get("GeneratedUID", "")
        uuid_ok = bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", uuid)) and any(c not in "0-" for c in uuid)
        groups, group_gids = [], []
        try:
            gids = os.getgrouplist(lookup_name, gid)  # type: ignore[attr-defined]
            group_gids = list(gids)
            import grp
            for g in gids:
                try:
                    groups.append(grp.getgrgid(g).gr_name)
                except Exception:
                    pass
            known = True
        except Exception:
            known = False
        return {"name": rec.get("RecordName", lookup_name), "uid": uid, "gid": gid,
                "home": rec.get("NFSHomeDirectory", nss.pw_dir if nss else ""),
                "shell": rec.get("UserShell", ""), "groups": groups, "group_gids": group_gids,
                "groups_known": known, "local": True, "uuid_valid": uuid_ok,
                "remote_origin": bool(rec.get("OriginalNode") or rec.get("OriginalAuthenticationAuthority")),
                "primary_group": None}

    def group_exists(self, name):
        if str(name).isdigit():
            try:
                import grp
                grp.getgrgid(int(name))
                return True
            except Exception:
                return False
        try:
            import grp
            grp.getgrnam(name)
            return True
        except Exception:
            return False

    def group_gid(self, name):
        if str(name).isdigit():
            return int(name)
        if sys.platform.startswith("linux"):
            text = self._read_local_text("/etc/group")
            if text:
                groups = parse_group(text)
                if name in groups:
                    return groups[name]["gid"]
        try:
            import grp
            return grp.getgrnam(name).gr_gid
        except Exception:
            return None

    def interface_cidrs(self):
        try:
            if sys.platform.startswith("linux"):
                exe = trusted_path("ip")
                if not exe:
                    return []
                state, out = run_bounded([exe, "-o", "-j", "addr", "show", "up"], cap=OUTPUT_CAP, timeout=10)
                if state == "ok":
                    parsed = parse_ip_json(out.decode("utf-8", "replace"))
                    if parsed:
                        return parsed
                state, out = run_bounded([exe, "-o", "addr", "show", "up"], cap=OUTPUT_CAP, timeout=10)
                if state != "ok":
                    return []
                return parse_ip_output(out.decode("utf-8", "replace"))
            if sys.platform == "darwin":
                exe = trusted_path("ifconfig")
                if not exe:
                    return []
                state, out = run_bounded([exe], cap=OUTPUT_CAP, timeout=10)
                if state != "ok":
                    return []
                return parse_ifconfig_output(out.decode("utf-8", "replace"))
        except Exception:
            return []
        return []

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


def _owner_allowed(info, daemon_uid):
    uid = info.get("uid")
    if uid is not None:
        return int(uid) == 0 or (daemon_uid is not None and int(uid) == int(daemon_uid))
    return info.get("owner") in ("root", DAEMON_ACCOUNT)


def chain_checks(checks, probe, targets, *, daemon_acct=None, operator_acct=None, control_gid=None,
                 require_search_for=None):
    """Walk every ancestor from / for targets: symlink, owner/write, ACL, numeric search.
    require_search_for: set subset of {'daemon','operator'} applied to all targets.
    Returns True if no chain FAIL was appended (excluding pre-existing checks)."""
    before = len([c for c in checks if c.status == FAIL])
    ancestors, seen = [], set()
    for target in targets:
        for anc in ancestors_of(target):
            if anc not in seen:
                seen.add(anc)
                ancestors.append(anc)
    daemon_uid = daemon_acct.get("uid") if daemon_acct else None
    daemon_gids = [daemon_acct.get("gid")] if daemon_acct and daemon_acct.get("gid") is not None else []
    op_uid = operator_acct.get("uid") if operator_acct else None
    op_gids = list(operator_acct.get("group_gids") or []) if operator_acct else []
    if operator_acct and operator_acct.get("gid") is not None and operator_acct["gid"] not in op_gids:
        op_gids.append(operator_acct["gid"])
    for anc in ancestors:
        info = probe.file_info(anc)
        if not info or not info.get("exists"):
            # Ancestors of a not-yet-created leaf may be missing only at the leaf's parent level;
            # still fail closed for chain components that should exist on a provisioned host.
            if anc in targets:
                continue
            checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc} is missing or unobserved",
                                rem(f"Create every ancestor of the cluster/service paths as a real directory")))
            continue
        if info.get("is_symlink"):
            checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc} is a symlink (chain walked without following links)",
                                rem(f"Remove the symlink ancestor {anc}")))
            continue
        if not info.get("is_dir", True):
            checks.append(Check(f"ancestor:{anc}", FAIL, f"ancestor {anc} is not a directory",
                                rem(f"Replace {anc} with a real directory")))
            continue
        acl = _acl_issue(info)
        if acl:
            checks.append(Check(f"ancestor-acl:{anc}", FAIL, f"ancestor {anc}: {acl}", rem(f"Remove ACLs from {anc}")))
            continue
        if not _owner_allowed(info, daemon_uid):
            checks.append(Check(f"ancestor-owner:{anc}", FAIL,
                                f"ancestor {anc} is not owned by root or {DAEMON_ACCOUNT}",
                                rem(f"Chown ancestor {anc} to root or {DAEMON_ACCOUNT}")))
            continue
        mode = info.get("mode")
        if mode is not None and int(mode) & 0o022 and not (int(mode) & 0o1000 and (info.get("uid") == 0 or info.get("owner") == "root")):
            checks.append(Check(f"ancestor-writable:{anc}", FAIL,
                                f"ancestor {anc} is group/world-writable (mode {int(mode):04o}) without a sticky root-owned exception",
                                rem(f"Remove group/world write from {anc} (or make it sticky root-owned where Rust allows)")))
            continue
        req = require_search_for or set()
        if "daemon" in req and daemon_acct is not None and not searchable_numeric(info, daemon_uid, daemon_gids):
            # Fall back to name-based bits when numeric ids are absent in fixtures.
            if info.get("uid") is None and searchable(info, DAEMON_ACCOUNT, [daemon_acct.get("primary_group") or DAEMON_ACCOUNT]):
                pass
            else:
                checks.append(Check("ancestor-search:daemon", FAIL,
                                    f"daemon {DAEMON_ACCOUNT} (UID+primary GID only) cannot search ancestor {anc}",
                                    rem("Grant the daemon search permission on every ancestor")))
        if "operator" in req and operator_acct is not None:
            op_groups = list(operator_acct.get("groups") or [])
            if not searchable_numeric(info, op_uid, op_gids) and not (info.get("uid") is None and searchable(info, operator_acct.get("name", ""), op_groups)):
                checks.append(Check("ancestor-search:operator", FAIL,
                                    f"operator cannot search ancestor {anc} (UID+GIDs including control group)",
                                    rem("Grant the operator search permission on every ancestor of the control directory")))
    after = len([c for c in checks if c.status == FAIL])
    return after == before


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
        # The plist is verified solely as a registration (coherent absent on a fresh host).
        info, content, expected = _probe_artifact(probe, MAC_PLIST, "com.arxcovo.arxd.plist")
        checks.append(artifact_check("plist", MAC_PLIST, info, content, expected))
    checks.append(Check("manager-state", WARN,
                        "loaded systemd/launchd manager state is unchecked (unverified until `arxd service status`); private config/state beyond the registrations above also remains unchecked here",
                        rem("After install, verify with arxd service status")))

    control_gid = resolve_control_gid(probe, args.control_group)
    build_acct = probe.account(args.build_account)
    # Display label for numeric selectors comes from the resolved record.
    build_label = (build_acct or {}).get("name") or args.build_account
    checks.append(check_account(build_label, build_acct, platform_name=plat, kind="build",
                                control_group=args.control_group, mode=args.mode, control_gid=control_gid))
    checks.append(Check("sudoers-manual", WARN,
                        "no sudoers/sudo rule for the build account was NOT verified by this preflight; manual check required",
                        rem("Manually confirm the build account has no sudoers rule")))
    client_acct = None
    if args.client_account:
        client_acct = probe.account(args.client_account)
        client_label = (client_acct or {}).get("name") or args.client_account
        checks.append(check_account(client_label, client_acct, platform_name=plat, kind="client",
                                    control_group=args.control_group, mode=args.mode, control_gid=control_gid))
        if args.mode == "basic" and build_acct is not None and client_acct is not None:
            checks.append(check_distinct_accounts([(build_label, build_acct), (client_label, client_acct)],
                                                  label="accounts-distinct-standalone"))
    else:
        checks.append(Check("account:client", WARN, "no --client-account supplied; client account was not checked",
                            rem("Re-run with --client-account <your-login>")))

    daemon_acct = operator_acct = None
    control_path = f"{CLUSTER_LIB}/control"
    if args.mode == "cluster" and plat == "linux":
        daemon_acct = probe.account(DAEMON_ACCOUNT)
        checks.append(check_account(DAEMON_ACCOUNT, daemon_acct, platform_name=plat, kind="daemon",
                                    control_group=args.control_group, mode=args.mode, control_gid=control_gid))
        operator_acct = probe.account(args.operator_account)
        op_label = (operator_acct or {}).get("name") or args.operator_account
        checks.append(check_account(op_label, operator_acct, platform_name=plat, kind="operator",
                                    control_group=args.control_group, mode=args.mode, control_gid=control_gid))
        if not probe.group_exists(args.control_group):
            checks.append(Check(f"group:{args.control_group}", FAIL, f"control group {args.control_group} was not found",
                                rem(f"Create the control group {args.control_group}")))
        else:
            checks.append(Check(f"group:{args.control_group}", PASS, f"control group {args.control_group} exists", ""))
        pairs = [(build_label, build_acct),
                 ((client_acct or {}).get("name") or args.client_account, client_acct),
                 (op_label, operator_acct), (DAEMON_ACCOUNT, daemon_acct)]
        present_pairs = [(n, a) for n, a in pairs if n and a is not None]
        checks.append(check_distinct_accounts(present_pairs))
        if not args.client_account:
            checks.append(Check("accounts-distinct-partial", WARN,
                                "client/agent account not supplied; role distinctness is partial (not all 4 roles verified distinct)",
                                rem("Re-run with --client-account <your-login> to verify all 4 roles")))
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
        # Full topology: every cluster path + service roots + socket parent + workspace.
        socket_parent_path = socket_parent(args.owner_socket) if args.owner_socket else control_path
        topology_targets = list(cluster_paths) + [CLUSTER_CONFIG, socket_parent_path] + SERVICE_ROOTS
        workspace = getattr(args, "workspace", None)
        if workspace:
            topology_targets.append(workspace)
        else:
            checks.append(Check("workspace-unchecked", WARN,
                                "build workspace was not supplied (--workspace omitted); build-workspace disjointness was unchecked",
                                rem("Re-run with --workspace <build-workspace> to verify disjointness")))
        # Ancestor chains from / (symlink/owner/write/ACL/search) for all targets.
        chain_checks(checks, probe, topology_targets, daemon_acct=daemon_acct,
                     operator_acct=operator_acct, control_gid=control_gid,
                     require_search_for={"daemon"})
        chain_checks(checks, probe, [control_path, socket_parent_path], daemon_acct=daemon_acct,
                     operator_acct=operator_acct, control_gid=control_gid,
                     require_search_for={"operator"})
        # Preexisting cluster config: metadata/ACL only, contents never read.
        cfg_info = probe.file_info(CLUSTER_CONFIG)
        if cfg_info and cfg_info.get("exists"):
            cfg_acl = _acl_issue(cfg_info)
            if cfg_acl:
                checks.append(Check("cluster-config-file", FAIL, f"{CLUSTER_CONFIG}: {cfg_acl}",
                                    rem(f"Remove ACLs from {CLUSTER_CONFIG}")))
            elif cfg_info.get("is_symlink") or not cfg_info.get("is_file", True):
                checks.append(Check("cluster-config-file", FAIL, f"{CLUSTER_CONFIG} is not a regular non-symlink file",
                                    rem(f"Inspect {CLUSTER_CONFIG} before running cluster-config")))
            else:
                checks.append(Check("cluster-config-file", PASS, f"{CLUSTER_CONFIG} metadata/ACL verified (contents not read)", ""))
        else:
            checks.append(Check("cluster-config-file", PASS, f"{CLUSTER_CONFIG} is absent (not yet created by cluster-config)", ""))
        # Object identities across all targets and their ancestors.
        all_items, seen_paths = [], set()
        for target in topology_targets:
            for anc in ancestors_of(target):
                if anc not in seen_paths:
                    seen_paths.add(anc)
                    all_items.append((anc, probe.file_info(anc)))
            all_items.append((target, probe.file_info(target)))
        checks.append(check_object_identities(all_items))
        # Canonical disjointness: cluster + socket parent vs service roots/workspace/home.
        overlap_found = False
        candidates = list(cluster_paths) + [socket_parent_path]
        forbiddens = SERVICE_ROOTS + ["/home"] + ([workspace] if workspace else [])
        for base in candidates:
            for forbidden in forbiddens:
                # A socket parent equal to its own control dir is inside CLUSTER_LIB by design;
                # still fail against service roots/workspace.
                if paths_overlap(base, forbidden):
                    overlap_found = True
                    checks.append(Check("disjoint", FAIL, f"{base} overlaps {forbidden}",
                                        rem("Keep cluster paths and the owner socket disjoint from service roots, /home and the build workspace")))
        if workspace:
            for base in candidates:
                if paths_overlap(base, workspace):
                    overlap_found = True
        if not overlap_found:
            checks.append(Check("disjoint", PASS, "cluster paths and owner socket are disjoint from service roots, /home and workspace", ""))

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
    # Standalone inputs are validated by the same contract (not silently narrower).
    network_context = is_cluster or bool(args.peer_ip or args.issuer_ip)
    if network_context and args.role == "founder" and args.issuer_ip:
        checks.append(Check("issuer-role", FAIL, "a founder must not supply --issuer-ip",
                            rem("Remove --issuer-ip for --role founder")))
    if network_context and args.role == "joiner" and (is_cluster or args.peer_ip or args.issuer_ip):
        if not args.issuer_ip:
            checks.append(Check("issuer-required", FAIL, "joiner requires --issuer-ip (founder peer address); it was omitted",
                                rem("Re-run joiner with --issuer-ip <founder-lan-ip>")))
        if not args.peer_ip:
            checks.append(Check("peer-required", FAIL, "joiner requires --peer-ip (this host LAN address); it was omitted",
                                rem("Re-run joiner with --peer-ip <this-host-lan-ip>")))
    peer_ifaces = []
    if args.peer_ip:
        if not is_private_ip(args.peer_ip):
            checks.append(Check("peer-ip", FAIL, "peer IP is invalid, scoped, or not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                                rem("Pick a LAN address that is RFC1918, 100.64.0.0/10 or IPv6 ULA for --peer-ip")))
        else:
            checks.append(Check("peer-ip", PASS, "peer IP is private/CGNAT/ULA", ""))
            peer_ifaces, err = peer_interfaces(args.peer_ip, probe.interface_cidrs())
            if not peer_ifaces:
                checks.append(Check("peer-interface", FAIL, err or "peer IP is not on an up local interface",
                                    rem("Use a peer address assigned to an up local interface")))
            else:
                checks.append(Check("peer-interface", PASS, "peer IP is assigned to an up local interface", ""))
    if args.issuer_ip and not (network_context and args.role == "founder"):
        if not is_private_ip(args.issuer_ip):
            checks.append(Check("issuer-ip", FAIL, "issuer IP is invalid, scoped, or not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                                rem("Use the founder LAN address for --issuer-ip")))
        elif args.role == "joiner":
            if peer_ifaces:
                status, detail = issuer_for_peer_any(args.issuer_ip, peer_ifaces)
                checks.append(Check("issuer-subnet", status, detail,
                                    "" if status == PASS else rem("Joiner and founder must share a qualifying peer interface subnet; a /32 Tailscale interface cannot contain a distinct founder address")))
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
    """All parse errors are a fixed sanitized token; abbreviations disabled."""

    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message):
        sys.stderr.write("preflight: invalid-arguments\n")
        raise SystemExit(2)


def build_parser(sanitize=False):
    # `sanitize` retained for compatibility; every parser is sanitized.
    p = SanitizedParser(description="Read-only host onboarding preflight (see docs/host-onboarding.md)")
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
    p.add_argument("--workspace", default=None,
                   help="build workspace for disjointness checks (cluster topology)")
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
