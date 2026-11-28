#!/usr/bin/env python3
"""Read-only Mac mini (macOS) & Linux host onboarding preflight dry-run helper.

Stdlib only. Never calls sudo, never modifies files, users, groups, services
or system state. Rules mirror docs/host-onboarding.md and the Rust sources
cited there (service/layout.rs, native_unix.rs, cluster_install.rs,
owner_query.rs). Safe with ``python3 -I -B``.

Real Mac mini and Linux host onboarding is unverified on real hardware.
"""
import argparse
import ipaddress
import json
import os
import platform as _platform
import re
import shutil
import subprocess
import sys

DOC = "docs/host-onboarding.md"
PASS, WARN, FAIL = "PASS", "WARN", "FAIL"

LINUX_BINARY = "/usr/local/libexec/arxcovo/arxd"
LINUX_UNIT = "/etc/systemd/system/arxd.service"
MAC_BINARY = "/Library/Application Support/Arxcovo/libexec/arxd"
MAC_SUPPORT = "/Library/Application Support/Arxcovo"
MAC_PLIST = "/Library/LaunchDaemons/com.arxcovo.arxd.plist"
CLUSTER_ETC = "/etc/arxcovo-cluster"
CLUSTER_LIB = "/var/lib/arxcovo-cluster"
CLUSTER_PRIVATE = ["workspace", "state", "credentials", "wrap", "history", "pki", "pki/custody"]
ADMIN_GROUPS = {"sudo", "wheel", "admin"}
SOCKET_CHARSET = re.compile(r"^[A-Za-z0-9/_.\-]+$")
SYSTEMD_RE = re.compile(r"(?:systemd\s+)?(\d+)(?:\.(\d+))?")


class Check:
    __slots__ = ("name", "status", "detail", "remediation")

    def __init__(self, name, status, detail, remediation=""):
        self.name, self.status, self.detail, self.remediation = name, status, detail, remediation

    def to_dict(self):
        return {"name": self.name, "status": self.status, "detail": self.detail,
                "remediation": self.remediation}


def rem(action):
    return f"{action} (see {DOC})"


# ---------- pure helpers (unit-tested) ----------
def parse_systemd_major(text):
    """Return systemd major version int or None. Handles 'systemd 255 (255.4-1ubuntu8.19)'."""
    if not text:
        return None
    m = SYSTEMD_RE.search(text.strip().splitlines()[0] if text.strip() else "")
    if not m:
        # try any line containing systemd
        for line in text.splitlines():
            m = SYSTEMD_RE.search(line)
            if m and "systemd" in line:
                break
            m = None
        if not m:
            return None
    try:
        return int(m.group(1))
    except (TypeError, ValueError):
        return None


def systemd_status(text):
    v = parse_systemd_major(text)
    if v is None:
        return FAIL, "systemd version could not be determined from systemctl --version"
    if v >= 254:
        return PASS, f"systemd {v} >= 254"
    return FAIL, f"systemd {v} < 254"


def is_login_shell(shell):
    if not shell or not shell.strip():
        return False
    s = shell.strip()
    return not (s.endswith("nologin") or s.endswith("false"))


def is_private_ip(value):
    """RFC1918, 100.64.0.0/10 CGNAT, or IPv6 ULA; rejects public/loopback/etc."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        # is_reserved excludes some RFC1918-adjacent; handled explicitly below for v4
        if isinstance(ip, ipaddress.IPv4Address):
            pass
        else:
            return False
    if isinstance(ip, ipaddress.IPv4Address):
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return False
        nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
        return any(ip in ipaddress.ip_network(n) for n in nets)
    return ip in ipaddress.ip_network("fc00::/7")


def validate_owner_socket(value):
    """<=100 bytes, charset A-Za-z0-9/_-., absolute canonical, not directly under /."""
    if not value:
        return False, "owner socket path is empty"
    if len(value.encode("utf-8")) > 100:
        return False, "owner socket exceeds 100 bytes"
    if not SOCKET_CHARSET.match(value):
        return False, "owner socket contains characters outside A-Z a-z 0-9 / _ - ."
    if not value.startswith("/") or value.startswith("//"):
        return False, "owner socket must be an absolute POSIX path"
    parts = value.split("/")
    if any(p in ("", ".", "..") for p in parts[1:]):
        return False, "owner socket path is not canonical"
    parent = value.rsplit("/", 1)[0]
    if parent == "" or parent == "/":
        return False, "owner socket must not be directly under /"
    return True, "owner socket path is valid"


def paths_overlap(a, b):
    def norm(p):
        return "/" + "/".join([c for c in p.split("/") if c])
    a, b = norm(a), norm(b)
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def issuer_in_subnet(issuer_ip, interface_cidrs):
    """interface_cidrs: iterable of CIDR strings like '192.168.50.10/24' or '100.x/32'.
    Returns (status, detail). A /32 (v4) or /128 (v6) interface cannot contain a
    distinct issuer -- the Tailscale trap."""
    try:
        issuer = ipaddress.ip_address(issuer_ip.strip())
    except ValueError:
        return FAIL, "issuer IP is not a valid IP address"
    saw = False
    for cidr in interface_cidrs or []:
        try:
            iface = ipaddress.ip_interface(cidr)
        except ValueError:
            continue
        if iface.ip.version != issuer.version:
            continue
        saw = True
        maxbits = 32 if issuer.version == 4 else 128
        if iface.network.prefixlen >= maxbits:
            continue  # host route only; cannot contain a distinct peer
        if issuer in iface.network:
            return PASS, "issuer lies within the interface subnet"
    if saw:
        return FAIL, "issuer does not lie within any non-host interface subnet (/32 Tailscale interfaces cannot satisfy the join route check)"
    return FAIL, "no usable interface subnet was found for the issuer check"


def check_account(name, acct, *, platform_name, kind, control_group="arxd-control",
                  daemon_account="arxd-cluster"):
    """acct: dict(uid,shell,home,groups,primary_group) or None. kind: build|client|daemon|operator|agent"""
    if acct is None:
        return Check(f"account:{name}", FAIL, f"account {name} was not found",
                     rem(f"Create account {name} as a standard account"))
    issues = []
    uid = acct.get("uid")
    if uid is None or int(uid) < 1000:
        issues.append(f"UID {uid} is below 1000 (system accounts are refused)")
    if not is_login_shell(acct.get("shell", "")):
        issues.append(f"shell {acct.get('shell')!r} is not a login shell (nologin/false refused)")
    groups = set(acct.get("groups") or [])
    if kind == "build":
        bad = groups & ADMIN_GROUPS
        if bad:
            issues.append(f"build account is in admin group(s): {', '.join(sorted(bad))}")
        home = acct.get("home") or ""
        if platform_name == "linux" and (home == "/home" or home.startswith("/home/")):
            issues.append("build account home is under /home on Linux (the drop-in hides /home)")
    elif kind == "daemon":
        bad = groups & {"sudo", "wheel"}
        if bad:
            issues.append(f"daemon account is in admin group(s): {', '.join(sorted(bad))}")
        primary = acct.get("primary_group")
        if primary is not None and primary != name:
            issues.append("daemon account does not have its own primary group")
    elif kind == "operator":
        if control_group not in groups:
            issues.append(f"operator account is not in control group {control_group}")
    elif kind in ("client", "agent"):
        if control_group in groups:
            issues.append(f"{kind} account must not be in control group {control_group}")
    if issues:
        return Check(f"account:{name}", FAIL, "; ".join(issues),
                     rem(f"Fix account {name} per the account rules"))
    return Check(f"account:{name}", PASS, f"account {name} satisfies the {kind} rules", "")


def check_dir(path, info, *, expected_mode, expected_owner, expected_group):
    """info: dict(exists,is_symlink,is_dir,mode,owner,group,has_acl) or None"""
    if info is None or not info.get("exists"):
        return Check(f"dir:{path}", FAIL, f"directory {path} is missing",
                     rem(f"Create {path} with mode {expected_mode:04o} {expected_owner}:{expected_group}"))
    if info.get("is_symlink"):
        return Check(f"dir:{path}", FAIL, f"{path} is a symlink", rem(f"Replace the symlink at {path} with a real directory"))
    if not info.get("is_dir", True):
        return Check(f"dir:{path}", FAIL, f"{path} is not a directory", rem(f"Replace {path} with a real directory"))
    issues = []
    mode = info.get("mode")
    if mode is not None and int(mode) != expected_mode:
        issues.append(f"mode {int(mode):04o} != expected {expected_mode:04o}")
    if expected_mode == 0o2710 and mode is not None and not (int(mode) & 0o2000):
        issues.append("setgid bit is missing (expected 2710, not 0710)")
    if info.get("owner") not in (None, expected_owner):
        issues.append(f"owner {info.get('owner')} != {expected_owner}")
    # numeric fallback: owner may be uid; accept 0 for root handled by probe names
    if info.get("group") not in (None, expected_group):
        issues.append(f"group {info.get('group')} != {expected_group}")
    if info.get("has_acl"):
        issues.append("POSIX ACL entries are present (ACLs are prohibited)")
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
    issues = []
    mode = info.get("mode")
    if mode is not None and int(mode) != expected_mode:
        issues.append(f"mode {int(mode):04o} != expected {expected_mode:04o}")
    if info.get("owner") not in (None, expected_owner):
        issues.append(f"owner {info.get('owner')} != {expected_owner}")
    if info.get("group") not in (None, expected_group):
        issues.append(f"group {info.get('group')} != {expected_group}")
    if info.get("has_acl"):
        issues.append("POSIX ACL entries are present (ACLs are prohibited)")
    if issues:
        return Check(f"file:{path}", FAIL, "; ".join(issues), rem(f"Fix {path} ownership, mode and ACLs"))
    return Check(f"file:{path}", PASS, f"{path} is {expected_mode:04o} {expected_owner}:{expected_group}", "")


# ---------- real (read-only) probe ----------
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
        exe = shutil.which("systemctl")
        if not exe:
            return None
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
            return r.stdout or r.stderr
        except Exception:
            return None

    def launchctl_present(self):
        return shutil.which("launchctl") is not None

    def file_info(self, path):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return {"exists": False}
        except OSError:
            return {"exists": False}
        import stat as _stat
        info = {"exists": True, "is_symlink": os.path.islink(path),
                "is_dir": _stat.S_ISDIR(st.st_mode), "is_file": _stat.S_ISREG(st.st_mode),
                "mode": _stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                "owner": None, "group": None, "has_acl": self._has_acl(path)}
        try:
            import pwd
            info["owner"] = pwd.getpwuid(st.st_uid).pw_name
        except Exception:
            info["owner"] = str(st.st_uid)
        try:
            import grp
            info["group"] = grp.getgrgid(st.st_gid).gr_name
        except Exception:
            info["group"] = str(st.st_gid)
        return info

    def _has_acl(self, path):
        # Linux: getfacl named entries; macOS: ls -le ACL lines. Missing tools -> False.
        try:
            if sys.platform.startswith("linux") and shutil.which("getfacl"):
                r = subprocess.run(["getfacl", "-cp", "--", path], capture_output=True, text=True, timeout=10)
                for line in r.stdout.splitlines():
                    if line.startswith(("user:", "group:", "mask::")) and not line.startswith(("user::", "group::")):
                        parts = line.split(":")
                        if len(parts) >= 3 and parts[1]:
                            return True
                return False
            if sys.platform == "darwin" and shutil.which("ls"):
                r = subprocess.run(["ls", "-lde", "--", path], capture_output=True, text=True, timeout=10)
                # '+' in perms or numbered ACL lines indicate ACLs
                for line in r.stdout.splitlines():
                    stripped = line.strip()
                    if stripped and stripped[0].isdigit() and ":" in stripped:
                        return True
                    if len(line) > 10 and line[10] == "+":
                        return True
                return False
        except Exception:
            return False
        return False

    def account(self, name):
        try:
            import pwd, grp
            pw = pwd.getpwnam(name)
        except Exception:
            return None
        groups = []
        try:
            gids = os.getgrouplist(name, pw.pw_gid)  # type: ignore[attr-defined]
        except Exception:
            gids = [pw.pw_gid]
        for g in gids:
            try:
                groups.append(grp.getgrgid(g).gr_name)
            except Exception:
                pass
        primary = None
        try:
            import grp as _g
            primary = _g.getgrgid(pw.pw_gid).gr_name
        except Exception:
            pass
        return {"name": name, "uid": pw.pw_uid, "gid": pw.pw_gid, "home": pw.pw_dir,
                "shell": pw.pw_shell, "groups": groups, "primary_group": primary}

    def group_exists(self, name):
        try:
            import grp
            grp.getgrnam(name)
            return True
        except Exception:
            return False

    def interface_cidrs(self):
        cidrs = []
        try:
            if sys.platform.startswith("linux") and shutil.which("ip"):
                r = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"], capture_output=True, text=True, timeout=10)
                for line in r.stdout.splitlines():
                    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
                    if m:
                        cidrs.append(m.group(1))
                r6 = subprocess.run(["ip", "-o", "-f", "inet6", "addr", "show"], capture_output=True, text=True, timeout=10)
                for line in r6.stdout.splitlines():
                    m = re.search(r"inet6\s+([0-9a-fA-F:]+/\d+)", line)
                    if m:
                        cidrs.append(m.group(1))
            elif sys.platform == "darwin" and shutil.which("ifconfig"):
                r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=10)
                for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", r.stdout):
                    ip = m.group(1)
                    mask = int(m.group(2), 16)
                    prefix = bin(mask).count("1")
                    cidrs.append(f"{ip}/{prefix}")
        except Exception:
            pass
        return cidrs

    def dir_reachable(self, path):
        return os.path.isdir(path) and os.access(path, os.R_OK | os.X_OK)


def detect_platform(arg, probe):
    if arg in ("linux", "macos"):
        return arg
    p = probe.platform_name()
    return p if p in ("linux", "macos") else p


def run_checks(args, probe):
    checks = []
    plat = detect_platform(args.platform, probe)
    dry = bool(args.dry_run_host)
    # macOS cluster refusal is clean and immediate
    if plat == "macos" and args.mode == "cluster":
        checks.append(Check("cluster-mode", FAIL,
                            "cluster mode is Linux-only; macOS refuses cluster service settings",
                            rem("Use --mode basic on macOS; run cluster mode only on the Linux host")))
        return plat, checks
    if plat not in ("linux", "macos"):
        checks.append(Check("os", FAIL, f"unsupported platform {plat!r}; expected linux or macos",
                            rem("Run this preflight on the Linux host or the Mac mini")))
        return plat, checks

    # OS / arch
    arch = probe.arch() or ""
    if plat == "macos":
        if arch.lower() == "arm64":
            checks.append(Check("arch", PASS, "Apple Silicon (arm64) Mac", ""))
        else:
            checks.append(Check("arch", WARN, f"macOS architecture is {arch}, expected arm64 (Apple Silicon)",
                                rem("Note the architecture; the Mac mini target is Apple Silicon")))
    else:
        if arch.lower() in ("x86_64", "amd64"):
            checks.append(Check("arch", PASS, "x86_64 Linux host", ""))
        else:
            checks.append(Check("arch", WARN, f"Linux architecture is {arch}, expected x86_64",
                                rem("Note the architecture; the Linux target is x86_64")))
    checks.append(Check("os", PASS, f"platform {plat}", ""))

    # Manager
    if plat == "linux":
        text = probe.systemd_version_text()
        if text is None:
            checks.append(Check("systemd", FAIL, "systemctl was not found or produced no version",
                                rem("Install systemd 254 or newer and confirm with systemctl --version")))
        else:
            status, detail = systemd_status(text)
            checks.append(Check("systemd", status, detail,
                                "" if status == PASS else rem("Upgrade to systemd 254 or newer (systemctl --version must show 254+)")))
    else:
        if probe.launchctl_present():
            checks.append(Check("launchctl", PASS, "launchctl is available", ""))
        else:
            checks.append(Check("launchctl", FAIL, "launchctl was not found",
                                rem("Confirm launchctl is available on macOS")))

    if dry:
        # Host-environment only, sanitized tokens only (no usernames/IPs in details)
        foreign_paths = [LINUX_BINARY, LINUX_UNIT] if plat == "linux" else [MAC_BINARY, MAC_PLIST]
        for p in foreign_paths:
            info = probe.file_info(p)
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

    # Fixed binary / service paths (full mode)
    if plat == "linux":
        checks.append(check_file(LINUX_BINARY, probe.file_info(LINUX_BINARY),
                                 expected_mode=0o755, expected_owner="root", expected_group="root"))
    else:
        checks.append(check_dir(MAC_SUPPORT, probe.file_info(MAC_SUPPORT),
                                expected_mode=0o755, expected_owner="root", expected_group="wheel"))
        checks.append(check_file(MAC_BINARY, probe.file_info(MAC_BINARY),
                                 expected_mode=0o755, expected_owner="root", expected_group="wheel"))
        checks.append(check_file(MAC_PLIST, probe.file_info(MAC_PLIST),
                                 expected_mode=0o644, expected_owner="root", expected_group="wheel"))

    # Accounts
    build = probe.account(args.build_account)
    checks.append(check_account(args.build_account, build, platform_name=plat, kind="build",
                                control_group=args.control_group))
    if args.client_account:
        checks.append(check_account(args.client_account, probe.account(args.client_account),
                                    platform_name=plat, kind="client" if args.mode == "cluster" else "client",
                                    control_group=args.control_group))
    else:
        checks.append(Check("account:client", WARN, "no --client-account supplied; client account was not checked",
                            rem("Re-run with --client-account <your-login>")))

    if args.mode == "cluster" and plat == "linux":
        daemon = probe.account(args.daemon_account)
        checks.append(check_account(args.daemon_account, daemon, platform_name=plat, kind="daemon",
                                    control_group=args.control_group))
        checks.append(check_account(args.operator_account, probe.account(args.operator_account),
                                    platform_name=plat, kind="operator", control_group=args.control_group))
        if not probe.group_exists(args.control_group):
            checks.append(Check(f"group:{args.control_group}", FAIL, f"control group {args.control_group} was not found",
                                rem(f"Create the control group {args.control_group}")))
        else:
            checks.append(Check(f"group:{args.control_group}", PASS, f"control group {args.control_group} exists", ""))
        names = [args.build_account, args.client_account, args.operator_account, args.daemon_account]
        present = [n for n in names if n]
        if len(set(present)) != len(present):
            checks.append(Check("accounts-distinct", FAIL, "the four cluster accounts are not distinct",
                                rem("Use four distinct accounts: daemon, operator, agent/client and build")))
        else:
            checks.append(Check("accounts-distinct", PASS, "cluster accounts are distinct", ""))

        # Cluster directories
        checks.append(check_dir(CLUSTER_ETC, probe.file_info(CLUSTER_ETC),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        checks.append(check_dir(CLUSTER_LIB, probe.file_info(CLUSTER_LIB),
                                expected_mode=0o755, expected_owner="root", expected_group="root"))
        for sub in CLUSTER_PRIVATE:
            p = f"{CLUSTER_LIB}/{sub}"
            checks.append(check_dir(p, probe.file_info(p), expected_mode=0o700,
                                    expected_owner=args.daemon_account, expected_group=args.daemon_account))
        checks.append(check_dir(f"{CLUSTER_LIB}/control", probe.file_info(f"{CLUSTER_LIB}/control"),
                                expected_mode=0o2710, expected_owner=args.daemon_account,
                                expected_group=args.control_group))
        # symlink ancestors + disjointness (lexical)
        for base in [CLUSTER_ETC, CLUSTER_LIB]:
            cur = ""
            sym = False
            for part in [c for c in base.split("/") if c]:
                cur += "/" + part
                inf = probe.file_info(cur)
                if inf and inf.get("exists") and inf.get("is_symlink"):
                    sym = True
            if sym:
                checks.append(Check(f"symlink-ancestor:{base}", FAIL, f"a symlink ancestor was found under {base}",
                                    rem(f"Remove symlinks from the ancestors of {base}")))
        forbidden = ["/home", "/etc/arxcovo", "/var/lib/arxcovo"]
        for base in [CLUSTER_ETC, CLUSTER_LIB, f"{CLUSTER_LIB}/workspace"]:
            for f in forbidden:
                if paths_overlap(base, f):
                    checks.append(Check("disjoint", FAIL, f"{base} overlaps {f}",
                                        rem("Keep cluster paths disjoint from /home, /etc/arxcovo and /var/lib/arxcovo")))
        checks.append(Check("disjoint", PASS, "cluster paths are disjoint from /home, /etc/arxcovo and /var/lib/arxcovo", ""))

    # Network & socket (when supplied)
    if args.owner_socket:
        ok, detail = validate_owner_socket(args.owner_socket)
        checks.append(Check("owner-socket", PASS if ok else FAIL, detail,
                            "" if ok else rem("Use an owner socket of at most 100 bytes, charset A-Z a-z 0-9 / _ - ., not directly under /")))
    elif args.mode == "cluster":
        checks.append(Check("owner-socket", WARN, "no --owner-socket supplied; socket path was not checked",
                            rem("Re-run with --owner-socket /var/lib/arxcovo-cluster/control/owner.sock")))
    if args.peer_ip:
        ok = is_private_ip(args.peer_ip)
        checks.append(Check("peer-ip", PASS if ok else FAIL,
                            "peer IP is private/CGNAT/ULA" if ok else "peer IP is not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                            "" if ok else rem("Pick a LAN address that is RFC1918, 100.64.0.0/10 or IPv6 ULA for --peer-ip")))
    if args.issuer_ip:
        ok = is_private_ip(args.issuer_ip)
        if not ok:
            checks.append(Check("issuer-ip", FAIL, "issuer IP is not RFC1918, 100.64.0.0/10 or IPv6 ULA",
                                rem("Use the founder LAN address for --issuer-ip")))
        elif args.role == "joiner":
            cidrs = probe.interface_cidrs()
            # If peer-ip known, prefer its interface; still evaluate all cidrs
            status, detail = issuer_in_subnet(args.issuer_ip, cidrs)
            checks.append(Check("issuer-subnet", status, detail,
                                "" if status == PASS else rem("Joiner and founder must share one LAN subnet; a /32 Tailscale interface cannot contain the founder address")))
        else:
            checks.append(Check("issuer-ip", PASS, "issuer IP is private/CGNAT/ULA", ""))
    return plat, checks


def build_parser():
    p = argparse.ArgumentParser(description="Read-only host onboarding preflight (see docs/host-onboarding.md)")
    p.add_argument("--platform", choices=["auto", "linux", "macos"], default="auto")
    p.add_argument("--mode", choices=["basic", "cluster"], default="basic")
    p.add_argument("--role", choices=["founder", "joiner"], default="founder")
    p.add_argument("--build-account", default="arxcovo")
    p.add_argument("--client-account", default=None)
    p.add_argument("--operator-account", default="arxd-operator")
    p.add_argument("--control-group", default="arxd-control")
    p.add_argument("--daemon-account", default="arxd-cluster")
    p.add_argument("--peer-ip", default=None)
    p.add_argument("--issuer-ip", default=None)
    p.add_argument("--owner-socket", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--dry-run-host", action="store_true",
                   help="only host-environment checks suitable for a fresh unprovisioned machine / CI runner")
    return p


def main(argv=None, probe=None):
    args = build_parser().parse_args(argv)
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
        # dry-run JSON stays sanitized: details above never embed usernames/IPs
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


