#!/usr/bin/env python3
"""Read-only Mac mini (macOS) & Linux host onboarding preflight helper.
Stdlib only. Never calls sudo, never modifies files/users/groups/services.
Rules mirror docs/host-onboarding.md and Rust sources cited there
(layout.rs, native_unix.rs, native_macos_policy.rs, cluster_install.rs,
cluster_runtime/install.rs, cluster_owner.rs, owner_query.rs).
Safe with ``python3 -I -B``. Real hardware onboarding is unverified.
"""
import argparse
import errno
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
    "id": ["/usr/bin/id", "/bin/id"],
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
    """Parse `ip addr` text. Administrative <UP> only (IFF_UP); operstate is ignored."""
    out, current_up = [], True
    for line in (text or "").splitlines():
        flagm = re.search(r"<([^>]*)>", line)
        if flagm and re.match(r"\s*\d+:\s", line):
            flags = flagm.group(1).split(",")
            current_up = "UP" in flags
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
        up = "UP" in flags  # IFF_UP only; operstate is not a gate (cluster_runtime.rs)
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
    if "acl_state" in info:
        state = info.get("acl_state")
        return state if state in ("absent", "present", "unavailable") else "unavailable"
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
    out, _ok = parse_passwd_strict(text)
    return out


def parse_passwd_strict(text):
    """(users, ok): malformed lines or duplicate names/UIDs make ok=False."""
    out, uids, ok = {}, set(), True
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 7:
            ok = False
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            ok = False
            continue
        if parts[0] in out or uid in uids:
            ok = False
            continue
        uids.add(uid)
        out[parts[0]] = {"name": parts[0], "uid": uid, "gid": gid, "home": parts[5], "shell": parts[6]}
    return out, ok


def dscl_remote_origin(rec):
    """Remote iff OriginalNodeName is present and not /Local/Default."""
    origin = (rec or {}).get("OriginalNodeName")
    return bool(origin) and origin != "/Local/Default"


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


def effective_group_ids(username, primary_gid, getgrouplist_fn=None):
    """Effective GIDs from getgrouplist. None means the lookup is unverified."""
    fn = getgrouplist_fn if getgrouplist_fn is not None else getattr(os, "getgrouplist", None)
    if fn is None:
        return None
    try:
        return [int(g) for g in fn(username, int(primary_gid))]
    except Exception:
        return None


def _resolve_privileged_gids(resolve_gid):
    privileged = []
    if resolve_gid is None:
        try:
            import grp
            resolve_gid = lambda name: grp.getgrnam(name).gr_gid
        except Exception:
            return privileged
    for name in ("sudo", "wheel"):
        try:
            gid = resolve_gid(name)
        except Exception:
            gid = None
        if gid is not None:
            try:
                privileged.append(int(gid))
            except (TypeError, ValueError):
                pass
    return privileged


def linux_account_from_sources(selector, passwd_text, group_text, *, nss=None,
                               getgrouplist_fn=None, resolve_gid=None, protection="ok"):
    """Local Linux account from a protected passwd text plus effective GIDs.

    Supplementary sudo/wheel membership comes from getgrouplist and NSS GIDs,
    not from the literal /etc/group member column. protection is ok, rejected,
    or unverified.
    """
    selector = str(selector)
    if passwd_text is None:
        if protection == "unverified":
            if nss is None:
                return {"name": selector, "uid": None, "gid": None, "home": "", "shell": "",
                        "groups": [], "group_gids": [], "groups_known": False, "local": None,
                        "local_unverified": True, "source_unavailable": True, "primary_group": None}
            return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                    "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                    "local": None, "local_unverified": True, "source_unavailable": True,
                    "primary_group": None}
        if nss is None:
            return None
        return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                "local": False, "nss_agrees": True, "primary_group": None}
    users, db_ok = parse_passwd_strict(passwd_text)
    if not db_ok:
        return {"name": getattr(nss, "pw_name", selector), "uid": getattr(nss, "pw_uid", 1001),
                "gid": getattr(nss, "pw_gid", 1001), "home": getattr(nss, "pw_dir", "/"),
                "shell": getattr(nss, "pw_shell", "/bin/sh"), "groups": [], "group_gids": [],
                "groups_known": True, "local": True, "local_db_valid": False, "nss_agrees": True,
                "primary_group": None, "local_protected": protection != "rejected",
                "local_unverified": protection == "unverified"}
    if selector.isdigit():
        entry = next((rec for rec in users.values() if rec["uid"] == int(selector)), None)
    else:
        entry = users.get(selector)
    if entry is None:
        if nss is None:
            return None
        return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                "local": False, "nss_agrees": True, "primary_group": None}
    local_groups = parse_group(group_text) if group_text is not None else {}
    primary_group = None
    named = []
    for gname, grec in local_groups.items():
        if grec["gid"] == entry["gid"] and primary_group is None:
            primary_group = gname
        if entry["name"] in grec["members"] or grec["gid"] == entry["gid"]:
            named.append(gname)
    gids = effective_group_ids(entry["name"], entry["gid"], getgrouplist_fn)
    known = gids is not None
    if gids is None:
        gids = []
        for grec in local_groups.values():
            if entry["name"] in grec["members"] or grec["gid"] == entry["gid"]:
                gids.append(grec["gid"])
    if entry["gid"] not in gids:
        gids.append(entry["gid"])
    privileged = _resolve_privileged_gids(resolve_gid)
    if primary_group is None and resolve_gid is not None:
        pass
    if not named and known:
        try:
            import grp
            for gid in gids:
                try:
                    named.append(grp.getgrgid(int(gid)).gr_name)
                except Exception:
                    pass
        except Exception:
            pass
    agrees = bool(nss and nss.pw_uid == entry["uid"] and nss.pw_gid == entry["gid"] and nss.pw_name == entry["name"])
    return {"name": entry["name"], "uid": entry["uid"], "gid": entry["gid"], "home": entry["home"],
            "shell": entry["shell"], "groups": named, "group_gids": [int(g) for g in gids],
            "groups_known": known, "local": True,
            "nss_agrees": agrees if nss is not None else None,
            "local_db_valid": True, "local_protected": protection != "rejected",
            "local_unverified": protection == "unverified" or nss is None,
            "privileged_gids": privileged, "primary_group": primary_group}


def macos_account_from_record(rec, *, group_gids=None, groups=None, groups_known=True, nss=None):
    """Map one OpenDirectory record. Origin is OriginalNodeName, never OriginalNode."""
    rec = rec or {}
    name = rec.get("RecordName") or (nss.pw_name if nss else "")
    try:
        uid = int(rec.get("UniqueID", ""))
    except (TypeError, ValueError):
        uid = nss.pw_uid if nss else -1
    try:
        gid = int(rec.get("PrimaryGroupID", ""))
    except (TypeError, ValueError):
        gid = nss.pw_gid if nss else -1
    uuid = rec.get("GeneratedUID", "")
    uuid_ok = bool(re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", uuid)) and any(
            c not in "0-" for c in uuid)
    gids = [] if group_gids is None else [int(g) for g in group_gids]
    return {"name": name, "uid": uid, "gid": gid,
            "home": rec.get("NFSHomeDirectory", nss.pw_dir if nss else ""),
            "shell": rec.get("UserShell", ""), "groups": list(groups or []),
            "group_gids": gids, "groups_known": groups_known, "local": True,
            "uuid_valid": uuid_ok, "remote_origin": dscl_remote_origin(rec),
            "primary_group": None}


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
    if acct.get("local_db_valid") is False:
        issues.append("native local passwd database is malformed or has duplicate names/UIDs")
    if acct.get("local_protected") is False:
        issues.append("native local passwd database failed protected-file checks (root-owned 0644, nlink 1, ACL-free ancestors)")
    if acct.get("local_unverified"):
        uncertain = True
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
        priv = set()
        for g in acct.get("privileged_gids") or []:
            try:
                priv.add(int(g))
            except (TypeError, ValueError):
                pass
        is_admin = (0 in group_gids) or (gid_int in (0, "0")) or bool(groups & {"sudo", "wheel"}) or bool(group_gids & priv)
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


def owner_ancestor_issues(info, platform_name="linux"):
    """Owner-registration ancestor policy (owner_unix/layout): UID 0, Linux GID 0,
    no symlink, no group/world write, no SUID/SGID/sticky, ACL absent."""
    if not info or not info.get("exists"):
        return ["ancestor is missing or unobserved"]
    issues = []
    if info.get("is_symlink"):
        issues.append("ancestor is a symlink")
    if not info.get("is_dir", True):
        issues.append("ancestor is not a directory")
    uid = info.get("uid")
    if uid is not None:
        if int(uid) != 0:
            issues.append(f"ancestor UID {uid} != 0 (daemon-owned ancestors are refused)")
    elif info.get("owner") not in ("root", None):
        issues.append("ancestor is not root-owned")
    if platform_name == "linux":
        gid = info.get("gid")
        if gid is not None:
            if int(gid) != 0:
                issues.append(f"ancestor GID {gid} != 0 on Linux")
        elif info.get("group") not in ("root", None):
            issues.append("ancestor group is not root on Linux")
    mode = info.get("mode")
    if mode is not None:
        m = int(mode)
        if m & 0o022:
            issues.append(f"ancestor is group/world-writable (mode {m:04o})")
        if m & 0o7000:
            issues.append(f"ancestor has prohibited special bits SUID/SGID/sticky (mode {m:04o})")
    acl = acl_state_of(info)
    if acl == "present":
        issues.append("ancestor has POSIX ACL entries")
    elif acl == "unavailable":
        issues.append("ancestor ACL observation unavailable (fail closed)")
    return issues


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


def canonical_abs_path(path):
    """Absolute POSIX path with no empty, `.`, or `..` components."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return None
    if path != "/" and path.endswith("/"):
        return None
    if not path.isascii():
        return None
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return None
    return path


def classify_leaf_error(exc):
    """ENOENT/FileNotFoundError is absence. Every other OSError is an observation failure."""
    if isinstance(exc, FileNotFoundError):
        return "absent"
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.ENOENT:
        return "absent"
    return "error"


def evaluate_owner_ancestors(infos, platform_name="linux"):
    """Owner-registration chain from `/` downward, excluding the leaf.

    Leaf absence does not skip this. An empty observation fails closed.
    """
    issues = []
    if not infos:
        return ["ancestor chain was not observed"]
    for info in infos:
        issues.extend(owner_ancestor_issues(info, platform_name))
    return issues


def cluster_directory_targets():
    """Cluster directories only. The config file is not a directory target."""
    dirs = [CLUSTER_ETC, CLUSTER_LIB]
    dirs.extend(f"{CLUSTER_LIB}/{sub}" for sub in CLUSTER_PRIVATE)
    dirs.append(f"{CLUSTER_LIB}/control")
    return dirs


def cluster_search_targets(socket_parent_path):
    """Daemon searches cluster dirs and the config parent chain. Operator searches control.

    Ordinary service roots and the build workspace are disjointness checks only.
    """
    dirs = cluster_directory_targets()
    daemon = list(dict.fromkeys(dirs + [socket_parent_path, CLUSTER_ETC]))
    operator = list(dict.fromkeys([f"{CLUSTER_LIB}/control", socket_parent_path]))
    return daemon, operator


def config_parent_chain():
    """`/` -> `/etc` -> `/etc/arxcovo-cluster`. The cluster.json leaf is excluded."""
    return ancestors_of(CLUSTER_CONFIG)[:-1]


def artifact_check(name, path, info, content, expected):
    """absent=fresh PASS; verified=matches+protected (0644/root); otherwise foreign FAIL."""
    if info is not None and info.get("lstat_error"):
        return Check(f"registration:{name}", FAIL,
                     f"{path}: metadata observation failed ({info.get('lstat_error')}); not labelled absent (unverified)",
                     rem(f"Inspect permissions on {path} before running service install"))
    if info is not None and info.get("ancestors_safe") is False:
        # Unsafe ancestors fail even when the leaf itself is absent.
        return Check(f"registration:{name}", FAIL,
                     f"{path}: an ancestor is unsafe under the owner-registration policy (root-owned, no special/writable bits, ACL-free) even though the leaf may be absent",
                     rem(f"Fix the ancestors of {path} before running service install"))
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


LOCAL_FS_TYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "zfs"}
REMOTE_FS_TYPES = {"nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "9p"}


def parse_mountinfo(text):
    """Parse /proc/self/mountinfo lines into dicts (major_minor, mountpoint, fstype)."""
    out = []
    for line in (text or "").splitlines():
        # id parent major:minor root mountpoint options - fstype source superopts
        parts = line.split(" - ")
        if len(parts) != 2:
            continue
        left, right = parts[0].split(), parts[1].split()
        if len(left) < 5 or len(right) < 1:
            continue
        out.append({"major_minor": left[2], "root": left[3], "mountpoint": left[4], "fstype": right[0]})
    return out


def classify_fs_type(fstype):
    """Map a mount fstype. Anything outside the known sets is unverified."""
    kind = (fstype or "").lower()
    if kind in LOCAL_FS_TYPES:
        return "local"
    if kind in REMOTE_FS_TYPES:
        return "remote"
    return "unavailable"


def locality_from_mountinfo(major, minor, mountinfo_text):
    """Match a device id in a bounded mountinfo snapshot."""
    key = f"{int(major)}:{int(minor)}"
    for entry in parse_mountinfo(mountinfo_text):
        if entry["major_minor"] == key:
            return classify_fs_type(entry["fstype"])
    return "unavailable"


def fs_locality(fd, platform_name=None, mountinfo_text=None):
    """Return 'local'|'remote'|'unavailable' without a native ABI call.

    Linux: match the descriptor's st_dev major:minor in /proc/self/mountinfo.
    macOS and all other platforms: 'unavailable' (locality unverified safely).
    """
    plat = platform_name or sys.platform
    if not plat.startswith("linux"):
        return "unavailable"
    try:
        st = os.fstat(fd)
        major, minor = os.major(st.st_dev), os.minor(st.st_dev)
    except Exception:
        return "unavailable"
    if mountinfo_text is None:
        try:
            with open("/proc/self/mountinfo", "rb") as fh:
                mountinfo_text = fh.read(OUTPUT_CAP + 1)[:OUTPUT_CAP].decode("utf-8", "replace")
        except Exception:
            return "unavailable"
    return locality_from_mountinfo(major, minor, mountinfo_text)


# ---------- bounded trusted subprocess ----------
def trusted_path(name):
    for candidate in TRUSTED.get(name, []):
        try:
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                return candidate
        except OSError:
            continue
    return None


def _stream_flags():
    return {"eof": False, "overflow": False, "read_error": False}


def _read_fd_stream(fd, buffers, flags, cap, kill):
    """Daemon-thread reader over a raw fd via os.read; never swallows OSError."""
    try:
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                flags["read_error"] = True
                return
            except Exception:
                flags["read_error"] = True
                return
            if not chunk:
                flags["eof"] = True
                return
            if len(buffers) + len(chunk) > cap:
                flags["overflow"] = True
                try:
                    kill()
                except Exception:
                    pass
                return
            buffers.extend(chunk)
    except Exception:
        flags["read_error"] = True


def _bounded_state(flags_out, flags_err, timed_out, returncode):
    """ok only after a zero exit and clean EOF on both streams."""
    if timed_out:
        return "timeout"
    if flags_out["overflow"] or flags_err["overflow"]:
        return "overflow"
    if (flags_out["read_error"] or flags_err["read_error"]
            or not flags_out["eof"] or not flags_err["eof"]
            or returncode != 0):
        return "unavailable"
    return "ok"


def _run_bounded_proc(proc, cap=OUTPUT_CAP, timeout=10):
    buffers = {"out": bytearray(), "err": bytearray()}
    flags = {"out": _stream_flags(), "err": _stream_flags()}

    def kill():
        try:
            proc.kill()
        except Exception:
            pass

    threads = []
    for key, stream in (("out", proc.stdout), ("err", proc.stderr)):
        try:
            fd = stream.fileno()
        except Exception:
            flags[key]["read_error"] = True
            continue
        t = threading.Thread(target=_read_fd_stream, args=(fd, buffers[key], flags[key], cap, kill), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        timed_out = True
        kill()
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
    except Exception:
        timed_out = True
    if flags["out"]["overflow"] or flags["err"]["overflow"]:
        kill()
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
    # Bounded join. A grandchild can hold the pipe open past the deadline;
    # never close a stream a reader may still be blocked on.
    for t in threads:
        t.join(timeout=0.4)
    state = _bounded_state(flags["out"], flags["err"], timed_out, proc.returncode)
    # Close only after every reader has left os.read. A live reader may be
    # blocked on a pipe a grandchild still holds; closing it can hang.
    if threads and not any(t.is_alive() for t in threads):
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except Exception:
                pass
    return state, (bytes(buffers["out"]) if state == "ok" else b"")


def run_bounded(argv, cap=OUTPUT_CAP, timeout=10):
    """Incrementally read stdout/stderr over raw fds, each capped at `cap` bytes.

    Returns (state, stdout_bytes): ok, overflow, timeout, or unavailable.
    ok requires exit 0 and clean EOF on BOTH streams with no overflow and
    no read_error. Never buffers unboundedly and never returns truncated ok.
    """
    if not argv or not argv[0] or not os.path.isfile(argv[0]):
        return "unavailable", b""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception:
        return "unavailable", b""
    return _run_bounded_proc(proc, cap=cap, timeout=timeout)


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
        """True local / False remote / None unavailable. No native ABI call."""
        state = fs_locality(fd)
        return {"local": True, "remote": False, "unavailable": None}[state]

    def locality_for_fd(self, fd):
        """Ordinary locality adapter: 'local'|'remote'|'unavailable'."""
        return fs_locality(fd)

    def _acl_state_fd(self, fd):
        """ACL state from the OPENED fd (os.listxattr(fd)), never a later pathname."""
        try:
            listxattr = getattr(os, "listxattr", None)
            if listxattr is None:
                return "unavailable"
            try:
                attrs = listxattr(fd)
            except TypeError:
                return "unavailable"
            except OSError:
                return "unavailable"
            names = [str(a) for a in attrs]
            if any(a in names for a in ("system.posix_acl_access", "system.posix_acl_default")):
                return "present"
            if any("acl" in a.lower() for a in names):
                return "present"
            # Linux fds with no ACL xattrs are absent; macOS listxattr(fd) is not a
            # reliable NFS ACL probe, so treat non-Linux as unverified below.
            if sys.platform.startswith("linux"):
                return "absent"
            return "unavailable" if sys.platform == "darwin" else "absent"
        except Exception:
            return "unavailable"

    def read_artifact(self, path):
        # Ancestor policy runs before the leaf is classified, including when the
        # leaf is absent. A non-regular leaf is refused with no open.
        safe = self._ancestors_safe(path)
        info = self.file_info(path)
        info["ancestors_safe"] = bool(safe)
        if info.get("lstat_error") or not info.get("exists"):
            return info, None
        if not info.get("is_file") or info.get("is_symlink"):
            info["refused_nonregular"] = True
            return info, None
        if not safe:
            return info, None
        fd = self._open_leaf_relative(path)
        if fd is None:
            info["ancestors_safe"] = False
            return info, None
        try:
            st = os.fstat(fd)
            import stat as _s
            dst = {"is_file": _s.S_ISREG(st.st_mode), "nlink": st.st_nlink, "uid": st.st_uid,
                   "gid": st.st_gid, "mode": _s.S_IMODE(st.st_mode), "size": st.st_size,
                   "local_fs": self._local_fs_fd(fd), "local_checked": True,
                   "acl_state": self._acl_state_fd(fd)}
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

    def _pinned_chain_infos(self, path):
        """Descriptor-relative (dir_fd, O_NOFOLLOW) infos for ancestors incl `/`.
        Returns {ancestor_path: info} or None if dir_fd opens are unsupported."""
        if not hasattr(os, "open") or sys.platform.startswith("win"):
            return None
        try:
            root_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                              | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except Exception:
            return None
        import stat as _s
        infos, cur, fd = {}, "", root_fd

        def record(apath, the_fd):
            st = os.fstat(the_fd)
            infos[apath] = {"exists": True, "is_symlink": False, "is_dir": _s.S_ISDIR(st.st_mode),
                            "is_file": _s.S_ISREG(st.st_mode), "mode": _s.S_IMODE(st.st_mode),
                            "uid": st.st_uid, "gid": st.st_gid, "dev": st.st_dev, "ino": st.st_ino,
                            "nlink": st.st_nlink, "acl_state": self._acl_state_fd(the_fd)}

        try:
            record("/", fd)
            for part in [c for c in path.split("/") if c][:-1]:
                cur += "/" + part
                try:
                    next_fd = os.open(part, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                                      | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                                      dir_fd=fd)
                except OSError as exc:
                    # No pathname ACL probe: the component was not pinned.
                    if classify_leaf_error(exc) == "absent":
                        infos[cur] = {"exists": False}
                        break
                    try:
                        st = os.lstat(cur)
                        infos[cur] = {"exists": True, "is_symlink": _s.S_ISLNK(st.st_mode),
                                      "is_dir": _s.S_ISDIR(st.st_mode), "is_file": _s.S_ISREG(st.st_mode),
                                      "mode": _s.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                                      "dev": st.st_dev, "ino": st.st_ino, "acl_state": "unavailable"}
                    except OSError as follow:
                        if classify_leaf_error(follow) == "absent":
                            infos[cur] = {"exists": False}
                        else:
                            infos[cur] = {"exists": False, "lstat_error": type(follow).__name__}
                    break
                os.close(fd)
                fd = next_fd
                record(cur, fd)
            return infos
        except Exception:
            return infos or None
        finally:
            try:
                os.close(fd)
            except Exception:
                pass

    def _ancestors_safe(self, path):
        """Owner policy on EVERY ancestor incl `/`, even when the leaf is absent."""
        plat = "macos" if sys.platform == "darwin" else "linux"
        pinned = self._pinned_chain_infos(path)
        if pinned is not None:
            chain = [pinned.get(anc) for anc in ancestors_of(path)[:-1]]
        else:
            chain = [self.file_info(anc) for anc in ancestors_of(path)[:-1]]
        return not evaluate_owner_ancestors(chain, plat)

    def _open_leaf_relative(self, path):
        """Open the leaf via the pinned parent. None if any component cannot be pinned."""
        flags_dir = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        flags_file = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
        parts = [c for c in path.split("/") if c]
        if not parts:
            return None
        try:
            fd = os.open("/", flags_dir)
        except OSError:
            return None
        try:
            for part in parts[:-1]:
                try:
                    nxt = os.open(part, flags_dir, dir_fd=fd)
                except OSError:
                    return None
                os.close(fd)
                fd = nxt
            try:
                return os.open(parts[-1], flags_file, dir_fd=fd)
            except OSError:
                return None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def artifact_info(self, path):
        # Ancestor walk (including when the leaf is absent) then a relative leaf open.
        return self.read_artifact(path)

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

    def _id_dash_g(self, username):
        """Bounded `id -G` fallback when getgrouplist is unavailable."""
        if not username or any(c in username for c in " /\n"):
            return None
        exe = trusted_path("id")
        if not exe:
            return None
        state, out = run_bounded([exe, "-G", username], cap=4096, timeout=10)
        if state != "ok":
            return None
        try:
            return [int(part) for part in out.split()]
        except ValueError:
            return None

    def _group_getter(self, username, primary):
        native = getattr(os, "getgrouplist", None)
        if native is not None:
            try:
                return list(native(username, int(primary)))
            except Exception:
                pass
        alt = self._id_dash_g(username)
        if alt is None:
            raise OSError("group list unavailable")
        return alt

    def _passwd_observation(self):
        """(text, protection) for /etc/passwd. protection is ok|rejected|unverified|missing.

        The leaf is checked on the no-follow descriptor (mode 0644, root, nlink 1,
        ACL via that fd). Ancestors use the owner-registration policy.
        """
        path = "/etc/passwd"
        cap = 1024 * 1024
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            return (None, "missing") if classify_leaf_error(exc) == "absent" else (None, "unverified")
        try:
            st = os.fstat(fd)
            import stat as _s
            if not _s.S_ISREG(st.st_mode) or st.st_size > cap:
                return None, "rejected"
            data = b""
            while len(data) <= cap:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                data += chunk
            if len(data) > cap:
                return None, "rejected"
            text = data.decode("utf-8", "replace")
            acl = self._acl_state_fd(fd)
            leaf_ok = (st.st_nlink == 1 and st.st_uid == 0 and st.st_gid == 0
                       and _s.S_IMODE(st.st_mode) == 0o644)
            if acl == "unavailable":
                return text, "unverified"
            if not leaf_ok or acl != "absent" or not self._ancestors_safe(path):
                return text, "rejected"
            return text, "ok"
        except Exception:
            return None, "unverified"
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _account_linux(self, selector):
        text, protection = self._passwd_observation()
        if protection == "missing":
            text = None
            protection = "ok"
        group_text = self._read_local_text("/etc/group")
        nss = None
        try:
            import pwd
            nss = pwd.getpwuid(int(selector)) if str(selector).isdigit() else pwd.getpwnam(selector)
        except Exception:
            nss = None

        def resolve(name):
            import grp
            return grp.getgrnam(name).gr_gid

        return linux_account_from_sources(
            selector, text, group_text, nss=nss,
            getgrouplist_fn=lambda name, gid: self._group_getter(name, gid),
            resolve_gid=resolve, protection=protection)

    def _account_macos(self, selector):
        exe = trusted_path("dscl")
        lookup_name = selector
        nss = None
        try:
            import pwd
            nss = pwd.getpwuid(int(selector)) if str(selector).isdigit() else pwd.getpwnam(selector)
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
            if nss is None:
                return None
            return {"name": nss.pw_name, "uid": nss.pw_uid, "gid": nss.pw_gid, "home": nss.pw_dir,
                    "shell": nss.pw_shell, "groups": [], "group_gids": [], "groups_known": False,
                    "local": None, "source_unavailable": True, "primary_group": None}
        rec = parse_dscl_user(out.decode("utf-8", "replace"))
        try:
            gid = int(rec.get("PrimaryGroupID", ""))
        except ValueError:
            gid = nss.pw_gid if nss else -1
        groups, group_gids, known = [], [], False
        try:
            group_gids = [int(g) for g in self._group_getter(lookup_name, gid)]
            known = True
            import grp
            for g in group_gids:
                try:
                    groups.append(grp.getgrgid(g).gr_name)
                except Exception:
                    pass
        except Exception:
            known = False
        return macos_account_from_record(rec, group_gids=group_gids, groups=groups,
                                         groups_known=known, nss=nss)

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

    def pinned_metadata(self, path):
        """No-follow walk from `/`. Only ENOENT on the leaf is absence."""
        import stat as _s
        if not isinstance(path, str) or not path.startswith("/"):
            return {"exists": False, "lstat_error": "not-absolute"}
        flags_dir = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open("/", flags_dir)
        except OSError as exc:
            return {"exists": False, "lstat_error": type(exc).__name__}
        parts = [c for c in path.split("/") if c]

        def names(uid, gid):
            owner, group = str(uid), str(gid)
            try:
                import pwd
                owner = pwd.getpwuid(uid).pw_name
            except Exception:
                pass
            try:
                import grp
                group = grp.getgrgid(gid).gr_name
            except Exception:
                pass
            return owner, group

        try:
            if not parts:
                st = os.fstat(fd)
                owner, group = names(st.st_uid, st.st_gid)
                acl = self._acl_state_fd(fd)
                return {"exists": True, "is_symlink": False, "is_dir": True, "is_file": False,
                        "mode": _s.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                        "owner": owner, "group": group, "dev": st.st_dev, "ino": st.st_ino,
                        "nlink": st.st_nlink, "acl_state": acl, "has_acl": acl == "present"}
            for part in parts[:-1]:
                try:
                    nxt = os.open(part, flags_dir, dir_fd=fd)
                except OSError as exc:
                    if classify_leaf_error(exc) == "absent":
                        return {"exists": False}
                    return {"exists": False, "lstat_error": type(exc).__name__}
                os.close(fd)
                fd = nxt
            name = parts[-1]
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError as exc:
                if classify_leaf_error(exc) == "absent":
                    return {"exists": False}
                return {"exists": False, "lstat_error": type(exc).__name__}
            owner, group = names(st.st_uid, st.st_gid)
            info = {"exists": True, "is_symlink": _s.S_ISLNK(st.st_mode),
                    "is_dir": _s.S_ISDIR(st.st_mode), "is_file": _s.S_ISREG(st.st_mode),
                    "mode": _s.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                    "owner": owner, "group": group, "dev": st.st_dev, "ino": st.st_ino,
                    "nlink": st.st_nlink, "size": st.st_size}
            if info["is_symlink"]:
                info["acl_state"] = "unavailable"
                info["has_acl"] = False
                return info
            leaf_flags = flags_dir if info["is_dir"] else (
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                leaf = os.open(name, leaf_flags, dir_fd=fd)
            except OSError:
                info["acl_state"] = "unavailable"
                info["has_acl"] = False
                return info
            try:
                info["acl_state"] = self._acl_state_fd(leaf)
                info["has_acl"] = info["acl_state"] == "present"
            finally:
                os.close(leaf)
            return info
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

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
        info = observe(probe, anc)
        if info and info.get("lstat_error"):
            checks.append(Check(f"ancestor:{anc}", FAIL,
                                f"ancestor {anc}: metadata observation failed ({info.get('lstat_error')}); not labelled absent",
                                rem(f"Inspect permissions on {anc}")))
            continue
        if not info or not info.get("exists"):
            # A not-yet-created directory target is reported by check_dir.
            # Every real ancestor, including `/`, is still required.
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


def observe(probe, path):
    """Prefer a descriptor-pinned observation. Injected probes keep file_info."""
    fn = getattr(probe, "pinned_metadata", None)
    if callable(fn):
        try:
            return fn(path)
        except Exception:
            return {"exists": False, "lstat_error": "observation-failed"}
    return probe.file_info(path)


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
        checks.append(check_dir(CLUSTER_ETC, observe(probe, CLUSTER_ETC),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        checks.append(check_dir(CLUSTER_LIB, observe(probe, CLUSTER_LIB),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        cluster_paths = cluster_directory_targets()
        for sub in CLUSTER_PRIVATE:
            p = f"{CLUSTER_LIB}/{sub}"
            checks.append(check_dir(p, observe(probe, p), expected_mode=0o700,
                                    expected_owner=DAEMON_ACCOUNT, expected_group=DAEMON_ACCOUNT))
        checks.append(check_dir(control_path, observe(probe, control_path),
                                expected_mode=0o2710, expected_owner=DAEMON_ACCOUNT,
                                expected_group=args.control_group))
        # Cluster directories and the config's parent chain are separate from the
        # config file, ordinary service roots, and the build-owned workspace.
        socket_parent_path = socket_parent(args.owner_socket) if args.owner_socket else control_path
        workspace_arg = getattr(args, "workspace", None)
        workspace = None
        if not workspace_arg:
            checks.append(Check("workspace-unchecked", WARN,
                                "build workspace was not supplied (--workspace omitted); build-workspace disjointness was unchecked",
                                rem("Re-run with --workspace <build-workspace> to verify disjointness")))
        else:
            workspace = canonical_abs_path(workspace_arg)
            if workspace is None:
                checks.append(Check("workspace-path", FAIL,
                                    "build workspace is not a canonical absolute POSIX path",
                                    rem("Pass --workspace as an absolute path with no '.' or '..' components")))
        daemon_search, operator_search = cluster_search_targets(socket_parent_path)
        # Identity search stays on cluster paths. Service roots and the workspace
        # are compared for path and object overlap only, and the workspace leaf
        # may be owned by the build account.
        chain_checks(checks, probe, daemon_search,
                     daemon_acct=daemon_acct, operator_acct=operator_acct, control_gid=control_gid,
                     require_search_for={"daemon"})
        chain_checks(checks, probe, operator_search, daemon_acct=daemon_acct,
                     operator_acct=operator_acct, control_gid=control_gid,
                     require_search_for={"operator"})
        # Preexisting cluster config as a FILE: 0600 daemon-owned ACL-free, metadata only.
        cfg_info = observe(probe, CLUSTER_CONFIG)
        if cfg_info and cfg_info.get("lstat_error"):
            checks.append(Check("cluster-config-file", FAIL,
                                f"{CLUSTER_CONFIG}: metadata observation failed ({cfg_info.get('lstat_error')}); not labelled absent",
                                rem(f"Inspect permissions on {CLUSTER_CONFIG}")))
        elif cfg_info and cfg_info.get("exists"):
            cfg_acl = _acl_issue(cfg_info)
            cfg_issues = []
            if cfg_acl:
                cfg_issues.append(cfg_acl)
            if cfg_info.get("is_symlink") or not cfg_info.get("is_file", True):
                cfg_issues.append("is not a regular non-symlink file")
            if cfg_info.get("mode") is not None and int(cfg_info["mode"]) != 0o600:
                cfg_issues.append(f"mode {int(cfg_info['mode']):04o} != expected 0600")
            if cfg_info.get("owner") not in (None, DAEMON_ACCOUNT):
                cfg_issues.append(f"owner {cfg_info.get('owner')} != {DAEMON_ACCOUNT}")
            if cfg_issues:
                checks.append(Check("cluster-config-file", FAIL, f"{CLUSTER_CONFIG}: " + "; ".join(cfg_issues),
                                    rem(f"Fix {CLUSTER_CONFIG} to 0600 {DAEMON_ACCOUNT}-owned with no ACLs (contents are never read)")))
            else:
                checks.append(Check("cluster-config-file", PASS, f"{CLUSTER_CONFIG} metadata/ACL verified as 0600 daemon-owned file (contents not read)", ""))
        else:
            checks.append(Check("cluster-config-file", PASS, f"{CLUSTER_CONFIG} is absent (not yet created by cluster-config)", ""))
        # Object identities across all targets and their ancestors.
        topology_targets = list(cluster_paths) + [socket_parent_path] + list(SERVICE_ROOTS)
        if workspace:
            topology_targets.append(workspace)
        all_items, seen_paths = [], set()
        for target in topology_targets:
            for anc in ancestors_of(target):
                if anc not in seen_paths:
                    seen_paths.add(anc)
                    all_items.append((anc, observe(probe, anc)))
            if target not in seen_paths:
                seen_paths.add(target)
                all_items.append((target, observe(probe, target)))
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
            checks.append(check_dir(parent, observe(probe, parent), expected_mode=0o2710,
                                    expected_owner=DAEMON_ACCOUNT, expected_group=args.control_group))
            for sub in CLUSTER_PRIVATE:
                ws = f"{CLUSTER_LIB}/{sub}"
                if parent != control_path and paths_overlap(parent, ws):
                    checks.append(Check("disjoint-socket", FAIL,
                                        "owner socket parent nests inside a cluster private/workspace directory",
                                        rem("Place the owner socket under the 2710 control directory, not inside workspace or private directories")))
            for anc in ancestors_of(parent):
                info = observe(probe, anc)
                if info and info.get("lstat_error"):
                    checks.append(Check(f"ancestor:{anc}", FAIL,
                                        f"ancestor {anc}: metadata observation failed ({info.get('lstat_error')}); not labelled absent",
                                        rem(f"Inspect permissions on {anc}")))
                    continue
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
            sock_items = [(parent, observe(probe, parent)),
                          (f"{CLUSTER_LIB}/workspace", observe(probe, f"{CLUSTER_LIB}/workspace")),
                          ("/etc/arxcovo", observe(probe, "/etc/arxcovo")),
                          ("/var/lib/arxcovo", observe(probe, "/var/lib/arxcovo"))]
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
