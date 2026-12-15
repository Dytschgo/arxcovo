"""Privileged B1 refusal harness (ADR 0101 D2-3 item 5, D2-2 C2).

Runs the release static `arxcovo-b1` as root under exact and broken starting
profiles inside a private mount namespace with a fresh tmpfs `/run` and an
empty tmpfs `/usr/local/libexec/arxcovo`, so nothing on the host is read,
written or used as a fallback. A harness-owned `SOCK_SEQPACKET` receiver at the
installed `launch.sock` path observes what each B1 does on the wire.

Only a disposable GitHub-hosted Ubuntu runner of this repository's `ci.yml`
`rust` job may run it; every guard below must hold or the harness refuses
before touching anything. It sets no sysctl, reads no secret and changes no
host path outside its own namespace.
"""

import ctypes
import os
import socket
import struct
import subprocess
import sys

LAUNCH_SOCKET = "/run/arxcovo/installed/registration/launch.sock"
LIBEXEC = "/usr/local/libexec/arxcovo"
ABI = "--unit-abi=d2-2"
ARGV = ["arxcovo-b1", ABI]
BODY_REFUSED = 7
B1_START = 0x1C1
HELLO_LEN = 8 + 32
NS_FLAG = "ARX_B1_REFUSALS_PRIVATE_NS"
CHILD_TIMEOUT = 20

GUARDS = {
    "CI": "true",
    "GITHUB_ACTIONS": "true",
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "Linux",
    "RUNNER_ARCH": "X64",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo",
    "GITHUB_JOB": "rust",
}
IMAGES = ("ubuntu24",)


class Refused(Exception):
    pass


def guard_problems(environ, euid, mountinfo):
    """Every reason this host is not the disposable runner the harness needs."""
    problems = [f"{key}={environ.get(key)!r}" for key, want in GUARDS.items() if environ.get(key) != want]
    if environ.get("ImageOS") not in IMAGES:
        problems.append(f"ImageOS={environ.get('ImageOS')!r}")
    ref = environ.get("GITHUB_WORKFLOW_REF", "")
    if not ref.startswith(f"{GUARDS['GITHUB_REPOSITORY']}/.github/workflows/ci.yml@"):
        problems.append(f"GITHUB_WORKFLOW_REF={ref!r}")
    if not environ.get("GITHUB_RUN_ID", "").isdigit():
        problems.append("GITHUB_RUN_ID")
    if euid != 0:
        problems.append(f"euid={euid}")
    for key in environ:
        if any(word in key.upper() for word in ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")):
            problems.append(f"secret-shaped variable {key}")
    if mountinfo is not None and not private_root(mountinfo):
        problems.append("root mount propagation is not private")
    return problems


def private_root(mountinfo):
    """The `/` entry of a mountinfo text carries no `shared:` or `master:` tag."""
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) > 6 and fields[4] == "/":
            tags = fields[6:fields.index("-")] if "-" in fields else fields[6:]
            return not any(tag.startswith(("shared:", "master:")) for tag in tags)
    return False


def seccomp_mode(status):
    values = [line.split(":", 1)[1].strip() for line in status.splitlines() if line.startswith("Seccomp:")]
    return values[0] if len(values) == 1 else None


# ---------------------------------------------------------------------------
# Starting profiles, applied in the child between fork and exec.

PR_SET_NO_NEW_PRIVS = 38
PR_CAPBSET_DROP = 24
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
CAP_LAST_MAX = 63


class Profile:
    def __init__(self, bound=B1_START, nnp=True, filtered=True, ids=(0, 0, 0), gids=(0, 0, 0)):
        self.bound, self.nnp, self.filtered, self.ids, self.gids = bound, nnp, filtered, ids, gids

    def apply(self):
        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
        prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        last = int(open("/proc/sys/kernel/cap_last_cap").read())
        for cap in range(min(last, CAP_LAST_MAX) + 1):
            if not self.bound >> cap & 1 and prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0:
                os._exit(90)
        if self.filtered:
            # One instruction: BPF_RET | BPF_K, SECCOMP_RET_ALLOW.
            insn = struct.pack("HBBI", 0x06, 0, 0, 0x7FFF0000)
            buffer = ctypes.create_string_buffer(insn)
            prog = struct.pack("HxxxxxxP", 1, ctypes.addressof(buffer))
            fprog = ctypes.create_string_buffer(prog)
            if prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fprog), 0, 0) != 0:
                os._exit(91)
        if self.nnp and prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            os._exit(92)
        os.setresgid(*self.gids)
        os.setresuid(*self.ids)


# Receivers: what the harness's `launch.sock` does with one connection.
ABSENT, CLOSE_AFTER_HELLO, GARBAGE_AFTER_HELLO = "absent", "close-after-hello", "garbage-after-hello"

# (name, profile, receiver, via_relay, expect_hello)
CASES = (
    ("positive control: exact profile reaches the wire", Profile(), CLOSE_AFTER_HELLO, False, True),
    ("missing CAP_SETPCAP", Profile(bound=B1_START & ~0x100), CLOSE_AFTER_HELLO, False, False),
    ("extra capability", Profile(bound=B1_START | 0x2), CLOSE_AFTER_HELLO, False, False),
    ("no NoNewPrivs", Profile(nnp=False), CLOSE_AFTER_HELLO, False, False),
    ("no inherited filter", Profile(filtered=False), CLOSE_AFTER_HELLO, False, False),
    ("bad saved UID", Profile(ids=(0, 0, 4242)), CLOSE_AFTER_HELLO, False, False),
    ("bad GIDs", Profile(gids=(4242, 4242, 4242)), CLOSE_AFTER_HELLO, False, False),
    ("no registration socket", Profile(), ABSENT, False, False),
    ("garbage record 2", Profile(), GARBAGE_AFTER_HELLO, False, True),
    ("receiver is not the parent", Profile(), CLOSE_AFTER_HELLO, True, False),
)


def _receiver(kind):
    if kind == ABSENT:
        return None
    os.makedirs(os.path.dirname(LAUNCH_SOCKET), mode=0o700, exist_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    server.bind(LAUNCH_SOCKET)
    server.listen(1)
    server.settimeout(CHILD_TIMEOUT)
    return server


def _observe(server, kind, child_pid):
    """Accepts one connection; returns whether a root record 1 from `child_pid` arrived."""
    try:
        conn, _ = server.accept()
    except socket.timeout:
        return False
    with conn:
        conn.settimeout(CHILD_TIMEOUT)
        space = socket.CMSG_SPACE(struct.calcsize("3i"))
        data, controls, flags, _ = conn.recvmsg(HELLO_LEN + 1, space)
        creds = [struct.unpack("3i", d) for level, typ, d in controls
                 if level == socket.SOL_SOCKET and typ == socket.SCM_CREDENTIALS]
        hello = (len(data) == HELLO_LEN and data[:8] == b"ARXL\x01\x01\x00\x00" and not flags & socket.MSG_TRUNC
                 and len(creds) == 1 and creds[0][1:] == (0, 0)
                 and (child_pid is None or creds[0][0] == child_pid))
        if hello and kind == GARBAGE_AFTER_HELLO:
            conn.send(b"\x00" * 8)
        return hello


def run_case(image, case):
    name, profile, receiver, via_relay, expect_hello = case
    server = _receiver(receiver)
    try:
        if via_relay:
            # B1's parent is an intermediate process that forks it and passes its status
            # through; the receiver is then not B1's parent.
            relay = ("import os,sys\n"
                     "pid = os.fork()\n"
                     "if pid == 0:\n"
                     "    os.execve(sys.argv[1], sys.argv[2:], {})\n"
                     "sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))\n")
            child = subprocess.Popen([sys.executable, "-I", "-B", "-c", relay, image] + ARGV,
                                     env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, preexec_fn=profile.apply)
            observed_pid = None
        else:
            child = subprocess.Popen(ARGV, executable=image, env={}, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     preexec_fn=profile.apply)
            observed_pid = child.pid
        hello = _observe(server, receiver, observed_pid) if server else False
        status = child.wait(timeout=CHILD_TIMEOUT)
    finally:
        if server:
            server.close()
            os.unlink(LAUNCH_SOCKET)
    if status != BODY_REFUSED:
        raise Refused(f"{name}: exited {status}, want {BODY_REFUSED}")
    if hello != expect_hello:
        raise Refused(f"{name}: record 1 {'sent' if hello else 'absent'}, want {'sent' if expect_hello else 'absent'}")
    return name


def enter_private_namespace(argv):
    """Re-executes the harness in a private mount namespace with fresh trees."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", NS_FLAG: "1"}
    script = ("set -eu; mount --make-rprivate /; mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run; "
              f"mkdir -p {LIBEXEC}; mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs {LIBEXEC}; "
              'exec "$@"')
    os.execve("/usr/bin/unshare", ["unshare", "--mount", "--propagation", "private", "--",
                                   "/bin/sh", "-c", script, "sh", sys.executable, "-I", "-B", *argv], env)


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: harness.py <static arxcovo-b1>")
    image = os.path.realpath(argv[1])
    if os.environ.get(NS_FLAG) != "1":
        problems = guard_problems(dict(os.environ), os.geteuid(), None)
        if problems:
            raise SystemExit("REFUSED b1_refusals guards: " + "; ".join(problems))
        enter_private_namespace([os.path.abspath(__file__), image])
    if os.geteuid() != 0 or not private_root(open("/proc/self/mountinfo").read()):
        raise SystemExit("REFUSED b1_refusals: not a private root namespace")
    if os.listdir(LIBEXEC) or os.listdir("/run"):
        raise SystemExit("REFUSED b1_refusals: trees are not fresh")
    # The filter cases need an unfiltered harness: an inherited host filter would make
    # "no inherited filter" indistinguishable from the control.
    if seccomp_mode(open("/proc/self/status").read()) != "0":
        raise SystemExit("REFUSED b1_refusals: the harness itself is filtered")
    for case in CASES:
        print(f"PASS {run_case(image, case)}", flush=True)
    print(f"PASS arxcovo-b1 privileged refusals: {len(CASES)} cases, 0 skipped")


if __name__ == "__main__":
    main(sys.argv)
