"""Privileged B1 transition harness (ADR 0101 D2-3 item 5, D2-2 C2).

Runs the release static `arxcovo-b1` as root against a harness supervisor that
speaks records 1-4, inside an isolated world: a new PID namespace whose PID 1 is
a fake systemd manager on `/run/systemd/private`, a new cgroup namespace rooted
at a scratch cgroup holding `arxd.service/{supervisor,actor/process}`, and a
private mount namespace with a fresh procfs, a fresh cgroup2 mount and fresh
tmpfs trees for `/run`, the libexec directory and `/etc/systemd/system`. Every
mount is a direct syscall (no `mount(8)`, so no `/run/mount/utab`), and each
fresh tree is proven empty before anything is written to it. The inherited
cgroup2 mount is detached first: the kernel refuses (`EBUSY`) to stack the same
cgroup2 superblock on the root of its own mount, and only after the detach does
the new mount show the cgroup namespace's own root.

The positive control completes B1's whole transition: B1 attests, receives the
bound go, drops to the owner and executes the held `arxd`, here a tiny static-PIE
probe that asserts five zero capability sets, the owner IDs, no supplementary
groups, NNP and the inherited fd 3, then sends Role 4's record 5 on fd 3. The
supervisor accepts it exactly as `registration::stage_two` does: one record 5,
from the B1 task as the owner (`SCM_CREDENTIALS`), no descriptors, a nonzero
nonce that is not stage one's. The refusal cases each break exactly one fact and
require exit 7 (or 126 for a held exec failure) at the stage the wire, the fake
manager's answered calls (B1 queries the manager only after it verified record 2)
and the exited task's credentials prove.

Only a disposable GitHub-hosted Ubuntu runner of this repository's `ci.yml`
`rust` job may run it; every guard must hold before anything is touched. It sets
no sysctl, reads no secret, creates no host directory and removes its scratch
cgroups; every child is killed, reaped and relayed on any timeout or exception.
"""

import array
import ctypes
import os
import secrets
import select
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import wire  # noqa: E402

LAUNCH_SOCKET = "/run/arxcovo/installed/registration/launch.sock"
LIBEXEC = "/usr/local/libexec/arxcovo"
ARXD_PATH = LIBEXEC + "/arxd"
MANIFEST_PATH = LIBEXEC + "/release.sha256"
SYSTEMD_SYSTEM = "/etc/systemd/system"
PRIVATE_BUS = "/run/systemd/private"
INVOCATION_LINK = "/run/systemd/units/invocation:arxd.service"
SCRATCH = "/run/arxcovo-harness"
PROBE_MODE = SCRATCH + "/probe-mode"
SUPERVISOR_IMAGE = SCRATCH + "/arxd-supervisor-image"
UNIT = "/arxd.service"
CGROUP = "/sys/fs/cgroup"
ARGV = ["arxcovo-b1", "--unit-abi=d2-2"]
BODY_REFUSED = 7
EXEC_FAILED = 126
OWNER = (4242, 4243)
# B1's manager query: GetUnitByPIDFD for the supervisor and for itself, then six properties.
BUS_ANSWERS = 8
STEP_TIMEOUT = 15
CASE_TIMEOUT = 45
TOTAL_TIMEOUT = 600
FRESH_MOUNTS = (("/run",), ("/usr/local/libexec", "/usr/local"), (SYSTEMD_SYSTEM, "/etc/systemd"))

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


class CaseFailed(Refused):
    """One case's verdict failed; the world was reset (`kill_unit`), so later cases still run."""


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


def mounts(mountinfo):
    """`(mount point, fstype, propagation tags)` per mountinfo line, in mount order."""
    out = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if "-" not in fields or len(fields) < 7:
            continue
        sep = fields.index("-")
        out.append((fields[4], fields[sep + 1], tuple(fields[6:sep])))
    return out


def private_root(mountinfo):
    """The `/` entry of a mountinfo text carries no `shared:` or `master:` tag."""
    for point, _, tags in mounts(mountinfo):
        if point == "/":
            return not any(tag.startswith(("shared:", "master:")) for tag in tags)
    return False


def fresh_private(mountinfo, point, fstype):
    """The topmost mount at `point` is a private `fstype` mount."""
    top = [m for m in mounts(mountinfo) if m[0] == point]
    return bool(top) and top[-1][1] == fstype and not any(t.startswith(("shared:", "master:")) for t in top[-1][2])


def seccomp_mode(status):
    values = [line.split(":", 1)[1].strip() for line in status.splitlines() if line.startswith("Seccomp:")]
    return values[0] if len(values) == 1 else None


def mount_target(candidates, exists):
    """The first existing candidate: the path itself, else its nearest allowed ancestor.
    Nothing on the host is created before the fresh mount covers it."""
    for path in candidates:
        if exists(path):
            return path
    return None


# ---------------------------------------------------------------------------
# Kernel calls.

PR_SET_NO_NEW_PRIVS, PR_CAPBSET_DROP, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 24, 22, 2
CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWPID = 0x00020000, 0x02000000, 0x20000000
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REC, MS_PRIVATE = 2, 4, 8, 0x4000, 1 << 18
MNT_DETACH = 2
FRESH = MS_NOSUID | MS_NODEV | MS_NOEXEC


def libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    lib.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    lib.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    return lib


def checked(result, what):
    if result != 0:
        raise OSError(ctypes.get_errno(), what)


def mount(source, target, fstype, flags, data=None):
    enc = (lambda s: None if s is None else s.encode())
    checked(libc().mount(enc(source), enc(target), enc(fstype), flags, enc(data)), f"mount {target}")


def umount2(target, flags):
    checked(libc().umount2(target.encode(), flags), f"umount2 {target}")


def isolation_calls(fresh):
    """Every mount-table change of the isolated world, in order, as `(syscall, args)`.

    `/` goes private and recursive first, so nothing below propagates to the host. A new
    procfs belongs to the new PID namespace. The inherited cgroup2 mount at `/sys/fs/cgroup`
    shares the one cgroup2 superblock, and the kernel refuses (`EBUSY`) to mount that
    superblock on the root of a mount of itself, so the inherited mount is lazily detached
    in this private namespace before the fresh cgroup2 mount, which then roots at this
    cgroup namespace's root. Each fresh tree is a new tmpfs on an existing mount point.
    """
    calls = [(mount, (None, "/", None, MS_REC | MS_PRIVATE, None)),
             (mount, ("proc", "/proc", "proc", FRESH, None)),
             (umount2, (CGROUP, MNT_DETACH)),
             (mount, ("cgroup2", CGROUP, "cgroup2", FRESH, None))]
    calls += [(mount, ("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")) for target in fresh]
    return calls


def install_filter(rules):
    insns = b"".join(wire.program(rules)) if rules is not None else wire.insn(wire.RET, wire.ALLOW)
    buffer = ctypes.create_string_buffer(insns, len(insns))
    fprog = ctypes.create_string_buffer(struct.pack("HxxxxxxP", len(insns) // 8, ctypes.addressof(buffer)))
    checked(libc().prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fprog), 0, 0), "seccomp")


def restrict_bounding(bound):
    last = int(open("/proc/sys/kernel/cap_last_cap").read())
    for cap in range(min(last, 63) + 1):
        if not bound >> cap & 1:
            checked(libc().prctl(PR_CAPBSET_DROP, cap, 0, 0, 0), f"drop capability {cap}")


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


def place(path, data, mode):
    """Writes `data` beside `path` and renames it into place: a new inode every time."""
    temp = f"{path}.{secrets.token_hex(4)}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, data)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    os.rename(temp, path)


# ---------------------------------------------------------------------------
# Cases.

class Case:
    """One B1 run. Every field defaults to the positive control; a case breaks one fact.

    reached: "none" (no record 1), "hello" (record 1, no record 3) or "go" (record 4 sent).
    exited: the task's credentials when it ended, as a predicate over `wire.status_facts`.
    bus: the manager calls PID 1 answered; `BUS_ANSWERS` proves B1 passed record 2.
    registration: the supervisor's record 5 verdict (`registration_verdict`).
    """

    def __init__(self, name, *, reached, status=BODY_REFUSED, registration="absent", exited=None, bus=None,
                 bound=wire.B1_START, nnp=True, filtered=True, b1_uids=None, b1_gids=None, listener=True,
                 relay=False, garbage=False, owner=OWNER, arxd="probe", replace_after_attest=False,
                 deny=(), manager="exact", probe="registered"):
        self.name, self.reached, self.status, self.registration, self.exited = name, reached, status, registration, exited
        # How many manager calls PID 1 answered: B1 queries only after verifying record 2.
        self.bus = {"none": 0, "go": BUS_ANSWERS}.get(reached) if bus is None else bus
        self.bound, self.nnp, self.filtered, self.b1_uids, self.b1_gids = bound, nnp, filtered, b1_uids, b1_gids
        self.listener, self.relay, self.garbage, self.owner, self.arxd = listener, relay, garbage, owner, arxd
        self.replace_after_attest, self.deny, self.manager, self.probe = replace_after_attest, deny, manager, probe


def ids(uid, gid, groups=(), bound=0, caps=0):
    """The exited task held exactly these IDs, groups and capability sets."""
    def check(facts):
        return (facts.get("Uid") == (uid,) * 4 and facts.get("Gid") == (gid,) * 4 and facts.get("Groups") == tuple(groups)
                and facts.get("CapBnd") == bound and facts.get("NoNewPrivs") == 1
                and all(facts.get(k) == caps for k in ("CapEff", "CapPrm")) and facts.get("CapInh") == 0
                and facts.get("CapAmb") == 0)
    return check


SUPERVISOR_GROUPS = (0, 4)
ROOT = ids(0, 0, SUPERVISOR_GROUPS, wire.B1_REGISTERING, wire.B1_REGISTERING)
DROPPED = ids(*OWNER)

CASES = (
    Case("positive control: zero-set owner registration through the held exec", reached="go", status=0,
         registration="registered", exited=DROPPED),
    Case("missing CAP_SETPCAP", reached="none", bound=wire.B1_START & ~0x100),
    Case("extra capability", reached="none", bound=wire.B1_START | 0x2),
    Case("no NoNewPrivs", reached="none", nnp=False),
    Case("no inherited filter", reached="none", filtered=False),
    Case("bad real UID", reached="none", b1_uids=(4242, 0, 0)),
    Case("bad GIDs", reached="none", b1_gids=(4242, 4242, 4242)),
    Case("no registration socket", reached="none", listener=False),
    # B1's parent is a forked relay: `SO_PEERCRED` names the supervisor, `getppid` the relay,
    # so B1 refuses at connect before record 1 and the relay exits with B1's 7.
    Case("receiver is not the parent", reached="none", relay=True),
    Case("failed CAP_CHOWN drop", reached="none", deny=(("capset", {}, 1),)),
    Case("garbage record 2", reached="hello", bus=0, garbage=True),
    Case("root owner in the activation", reached="hello", bus=0, owner=(0, OWNER[1])),
    Case("sentinel owner in the activation", reached="hello", bus=0, owner=(OWNER[0], 0xFFFFFFFF)),
    Case("manager names B1 as MainPID", reached="hello", bus=BUS_ANSWERS, manager="main-is-b1"),
    Case("manager puts B1 in another unit", reached="hello", bus=BUS_ANSWERS, manager="b1-elsewhere"),
    Case("wrong arxd image", reached="hello", bus=BUS_ANSWERS, arxd="wrong", exited=ROOT),
    Case("group-writable arxd", reached="hello", bus=BUS_ANSWERS, arxd="writable", exited=ROOT),
    # The supervisor evidence stays the valid static-PIE release image; only the held
    # target is the dynamic loader ELF. B1 verifies record 2 and the manager (all calls
    # answered), then refuses the held image before record 3, still root before any drop.
    Case("dynamic loader ELF arxd", reached="hello", bus=BUS_ANSWERS, arxd="loader", exited=ROOT),
    Case("arxd replaced after record 3", reached="go", replace_after_attest=True, exited=ROOT),
    # After the go B1 runs NNP -> setgroups([]) -> setresgid(owner) -> drop bounding bits
    # ascending, CAP_SETPCAP last -> setresuid(owner) -> clear E/P/I/A -> read back; each
    # case's `exited` is the task exactly as the failing step left it.
    Case("failed setgroups", reached="go", deny=(("setgroups", {}, 1),), exited=ROOT),
    Case("failed setresgid", reached="go", deny=(("setresgid", {}, 1),),
         exited=ids(0, 0, (), wire.B1_REGISTERING, wire.B1_REGISTERING)),
    Case("failed bounding drop", reached="go", deny=(("prctl", {0: PR_CAPBSET_DROP, 1: 6}, 1),),
         exited=ids(0, OWNER[1], (), wire.B1_REGISTERING, wire.B1_REGISTERING)),
    Case("supplementary groups survive", reached="go", deny=(("setgroups", {}, 0),),
         exited=ids(OWNER[0], OWNER[1], SUPERVISOR_GROUPS)),
    Case("bad final UID 0", reached="go", deny=(("setresuid", {}, 0),), exited=ids(0, OWNER[1])),
    Case("held execveat fails", reached="go", status=EXEC_FAILED, deny=(("execveat", {}, 13),), exited=DROPPED),
    Case("final registration absent", reached="go", status=0, probe="silent", exited=DROPPED),
    Case("final registration from another task", reached="go", status=0, registration="wrong-task", probe="fork",
         exited=DROPPED),
)


def registration_verdict(messages, b1_pid, owner, hello_nonce):
    """The supervisor's record 5 check, as `registration::stage_two` runs it: `registered`
    only for exactly one record 5 from the B1 task as the owner, carrying a nonzero nonce
    other than stage one's; every other outcome names the refusal."""
    if not messages:
        return "absent"
    if len(messages) != 1:
        return "repeated"
    data, creds = messages[0]
    if creds is None or creds[0] != b1_pid:
        return "wrong-task"
    if creds[1:] != owner:
        return "wrong-ids"
    nonce = wire.actor_hello_nonce(data)
    return "registered" if nonce is not None and nonce != hello_nonce else "wrong-bytes"


# ---------------------------------------------------------------------------
# The supervisor: one fresh process per case, B1's parent and `launch.sock` owner.

def recv_record(conn, length, nfds):
    """One record with its credentials and descriptors; None at EOF, timeout or truncation."""
    space = socket.CMSG_SPACE(struct.calcsize("3i")) + socket.CMSG_SPACE(max(nfds, 1) * 4)
    try:
        data, controls, flags, _ = conn.recvmsg(length + 1, space)
    except (socket.timeout, ConnectionError):
        return None
    creds, fds = None, []
    for level, kind, payload in controls:
        if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
            creds = struct.unpack("3i", payload[:12])
        elif level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds += list(array.array("i", payload[: len(payload) - len(payload) % 4]))
    if not data or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(data) != length or len(fds) != nfds:
        for fd in fds:
            os.close(fd)
        return None
    return data, creds, fds


def relayed_status(status):
    """A relay's own exit code for its task's wait status: the code, or 128 + the signal."""
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code


def spawn(path, argv, prepare, relay=False):
    """Forks the task that runs `prepare` and executes `path`; returns the supervisor's child.

    With `relay`, that child is a plain fork that never executes anything: it forks the task,
    waits for it and exits with its status, so the task's parent is the relay, not the
    supervisor. The relay keeps the supervisor's full effective set and so reaches the B1
    image wherever it lives; executing a second interpreter with only `0x1c1` cannot (no
    `CAP_DAC_OVERRIDE` for a runner home of mode 0750)."""
    pid = os.fork()
    if pid == 0:
        try:
            null = os.open("/dev/null", os.O_RDWR)
            for target in (0, 1, 2):
                os.dup2(null, target)
            os.closerange(3, 65536)
            if relay:
                task = os.fork()
                if task != 0:
                    os._exit(relayed_status(os.waitpid(task, 0)[1]))
            prepare()
            os.execve(path, argv, {})
        finally:
            os._exit(99)
    return pid


def exited_facts(pid, deadline):
    """Waits for `pid` without reaping, reads its exit credentials, then reaps it."""
    while True:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if info is not None:
            break
        if time.monotonic() > deadline:
            raise Refused(f"pid {pid} did not exit")
        time.sleep(0.02)
    try:
        facts = wire.status_facts(read(f"/proc/{pid}/status"))
    except OSError:
        facts = {}
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), facts


def signal_name(code):
    try:
        return signal.Signals(code).name
    except ValueError:
        return str(code)


def kill_and_reap(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def own_identity(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino


def leaf_identity():
    fd = os.open(f"{CGROUP}{UNIT}/actor/process", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        mnt = [int(line.split()[1]) for line in read(f"/proc/self/fdinfo/{fd}").splitlines() if line.startswith("mnt_id:")]
        st = os.fstat(fd)
        return mnt[0], os.major(st.st_dev) << 32 | os.minor(st.st_dev), st.st_ino
    finally:
        os.close(fd)


def activation(case, world, b1_pid):
    launch_id = secrets.token_bytes(16)
    return wire.Activation(
        launch_id=launch_id, invocation=world["invocation"], boot=world["boot"], installation=world["installation"],
        release=world["release"], unit_definition=world["unit_definition"], arxd=world["arxd"], b1=world["b1"],
        closure=wire.launch_closure(world["b1"], world["arxd"]), owner=case.owner, supervisor_pid=os.getpid(),
        child_pid=b1_pid, clock=wire.CLOCK_MONOTONIC, supervisor_start=wire.start_ticks(read("/proc/self/stat")),
        deadline_ms=int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1000) + 60_000,
        supervisor_image=own_identity(SUPERVISOR_IMAGE),
        namespaces=[own_identity(f"/proc/self/ns/{ns}") for ns in ("pid", "user", "cgroup", "mnt")],
        leaf=leaf_identity())


def prepare_b1(case):
    def prepare():
        # The task itself (under a relay too) joins the actor leaf before it executes B1.
        write(f"{CGROUP}{UNIT}/actor/process/cgroup.procs", "0")
        if case.b1_gids:
            os.setresgid(*case.b1_gids)
        if case.b1_uids:
            os.setresuid(*case.b1_uids)
        if case.deny:
            install_filter(list(case.deny))
    return prepare


def converse(case, world, listener, pid, observed):
    """Records 1-4 and the final registration, recording how far the wire got."""
    listener.settimeout(0.05)
    deadline = time.monotonic() + STEP_TIMEOUT
    conn = None
    while conn is None and time.monotonic() < deadline:
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return
    if conn is None:
        return
    with conn:
        conn.settimeout(STEP_TIMEOUT)
        hello = recv_record(conn, wire.LENGTHS[1], 0)
        if hello is None or wire.body(hello[0], 1) is None or hello[1] != (pid, 0, 0):
            return
        observed["reached"] = "hello"
        observed["hello_nonce"] = hello[0][wire.HEADER:]
        transcript = wire.Transcript()
        transcript.absorb(hello[0])
        a = activation(case, world, pid)
        challenge = secrets.token_bytes(32)
        r2 = wire.supervisor_attest(hello[0][8:], challenge, a)
        if case.garbage:
            conn.send(b"\0" * 8)
        else:
            fds = [os.open(SUPERVISOR_IMAGE, os.O_RDONLY | os.O_CLOEXEC)]
            fds += [os.open(f"/proc/self/ns/{ns}", os.O_RDONLY | os.O_CLOEXEC) for ns in ("pid", "user", "cgroup", "mnt")]
            try:
                conn.sendmsg([r2], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))])
            finally:
                for fd in fds:
                    os.close(fd)
        transcript.absorb(r2)
        r3 = recv_record(conn, wire.LENGTHS[3], 6)
        if r3 is None:
            return
        try:
            attest = wire.b1_attest(r3[0])
            held = os.fstat(r3[2][5])
            named = os.stat(ARXD_PATH)
        finally:
            for fd in r3[2]:
                os.close(fd)
        if (attest is None or r3[1] != (pid, 0, 0) or attest != (challenge, a.launch_id, transcript.digest(), a.arxd)
                or (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino)):
            raise Refused(f"{case.name}: record 3 does not bind the transcript and the held arxd")
        transcript.absorb(r3[0])
        if case.replace_after_attest:
            place(ARXD_PATH, world["probe"], 0o755)
        conn.send(wire.go(transcript.digest(), a.launch_id, wire.start_ticks(read(f"/proc/{pid}/stat"))))
        observed["reached"] = "go"
        # Record 5 until Role 4's end of the connection closes.
        while True:
            message = recv_record(conn, wire.LENGTHS[5], 0)
            if message is None:
                break
            observed["messages"].append((message[0], message[1] and tuple(message[1])))


def supervise(case, world):
    """Body of the per-case supervisor process; returns the observation."""
    write(f"{CGROUP}{UNIT}/supervisor/cgroup.procs", "0")
    os.setgroups(list(SUPERVISOR_GROUPS))
    if case.nnp:
        checked(libc().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "NNP")
    if case.filtered:
        install_filter(None)
    restrict_bounding(case.bound)
    listener = None
    if case.listener:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.bind(LAUNCH_SOCKET)
        listener.listen(1)
    observed = {"reached": "none", "messages": [], "hello_nonce": None}
    # Under a relay, `pid` is the relay and B1 is its child: B1's parent is not the receiver.
    pid = spawn(world["b1_image"], ARGV, prepare_b1(case), relay=case.relay)
    reaped = False
    try:
        if listener is not None:
            converse(case, world, listener, pid, observed)
        observed["status"], observed["facts"] = exited_facts(pid, time.monotonic() + STEP_TIMEOUT)
        reaped = True
    finally:
        if not reaped:
            # The task (B1, or the relay's child) first, so no grandchild outlives its relay.
            try:
                write(f"{CGROUP}{UNIT}/actor/process/cgroup.kill", "1")
            finally:
                kill_and_reap(pid)
        if listener is not None:
            listener.close()
            os.unlink(LAUNCH_SOCKET)
    observed["registration"] = registration_verdict(observed["messages"], pid, OWNER, observed["hello_nonce"])
    return observed


def judge(case, observed):
    problems = []
    if observed["status"] != case.status:
        status = observed["status"]
        ended = f"killed by {signal_name(-status)}" if status < 0 else f"exited {status}"
        problems.append(f"{ended}, want {case.status}")
    if observed["reached"] != case.reached:
        problems.append(f"wire reached {observed['reached']}, want {case.reached}")
    if observed["registration"] != case.registration:
        problems.append(f"final registration {observed['registration']}, want {case.registration}")
    if case.exited is not None and not case.exited(observed["facts"]):
        problems.append(f"exit credentials {observed['facts']}")
    return problems


# ---------------------------------------------------------------------------
# PID 1: the fake manager on `/run/systemd/private`.

class Manager:
    def __init__(self, world):
        self.world = world
        self.answered = 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(PRIVATE_BUS)
        os.chmod(PRIVATE_BUS, 0o600)
        self.listener.listen(4)
        self.listener.setblocking(False)

    def unit_of(self, pid, case, supervisor):
        try:
            cgroup = read(f"/proc/{pid}/cgroup")
        except OSError:
            return None
        if pid == supervisor and cgroup == f"0::{UNIT}/supervisor\n":
            return wire.UNIT_OBJECT, "arxd.service"
        if cgroup == f"0::{UNIT}/actor/process\n":
            if case.manager == "b1-elsewhere":
                return "/org/freedesktop/systemd1/unit/other_2eservice", "other.service"
            return wire.UNIT_OBJECT, "arxd.service"
        return None

    def answer(self, kind, serial, fields, body, fds, case, supervisor, actor):
        member, path, reply = fields.get(3), fields.get(1), None
        if kind != wire.METHOD_CALL:
            return None, actor
        if member == "GetUnitByPIDFD" and fields.get(8) == "h" and fields.get(9) == 1 and len(fds) == 1:
            pid = [int(l.split()[1]) for l in read(f"/proc/self/fdinfo/{fds[0]}").splitlines() if l.startswith("Pid:")]
            unit = self.unit_of(pid[0], case, supervisor) if pid else None
            if pid and pid[0] != supervisor:
                actor = pid[0]
            if unit is not None:
                reply = ("osay", wire.osay(unit[0], unit[1], self.world["invocation"]))
        elif member == "Get" and path == wire.UNIT_OBJECT and fields.get(8) == "ss":
            interface, name = wire.call_args("ss", body)
            main = actor if case.manager == "main-is-b1" and actor else supervisor
            values = {"MainPID": ("u", main), "InvocationID": ("ay", self.world["invocation"]),
                      "FragmentPath": ("s", wire.UNIT_PATH), "DropInPaths": ("as", [wire.DROPIN_PATH]),
                      "NeedDaemonReload": ("b", False), "ControlGroup": ("s", UNIT)}
            if name in values and interface.startswith("org.freedesktop.systemd1."):
                reply = ("v", wire.variant(*values[name]))
        if reply is None:
            return wire.error(serial + 1000, serial), actor
        self.answered += 1
        return wire.method_return(serial + 1000, serial, *reply), actor

    def serve(self, conn, case, supervisor, deadline):
        """One B1 connection: SASL EXTERNAL with fd passing, then calls until EOF."""
        conn.settimeout(STEP_TIMEOUT)
        buffer, fds, began, actor = b"", [], False, None
        try:
            while time.monotonic() < deadline:
                data, controls, _, _ = conn.recvmsg(4096, socket.CMSG_SPACE(16 * 4))
                for level, kind, payload in controls:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        fds += list(array.array("i", payload[: len(payload) - len(payload) % 4]))
                if not data:
                    return
                buffer += data
                while not began and b"\r\n" in buffer:
                    line, buffer = buffer.split(b"\r\n", 1)
                    line = line.lstrip(b"\0")
                    if line.startswith(b"AUTH EXTERNAL "):
                        conn.sendall(b"OK " + secrets.token_hex(16).encode() + b"\r\n")
                    elif line == b"NEGOTIATE_UNIX_FD":
                        conn.sendall(b"AGREE_UNIX_FD\r\n")
                    elif line == b"BEGIN":
                        began = True
                    else:
                        conn.sendall(b"ERROR\r\n")
                while began:
                    total = wire.message_len(buffer)
                    if total is None or len(buffer) < total:
                        break
                    kind, serial, fields, body = wire.parse(buffer[:total])
                    buffer = buffer[total:]
                    used, fds = fds[: fields.get(9, 0)], fds[fields.get(9, 0):]
                    try:
                        reply, actor = self.answer(kind, serial, fields, body, used, case, supervisor, actor)
                    finally:
                        for fd in used:
                            os.close(fd)
                    if reply is not None:
                        conn.sendall(reply)
        except (socket.timeout, ConnectionError):
            return
        finally:
            for fd in fds:
                os.close(fd)


def run_case(case, world, manager):
    """Forks one supervisor, serves the bus until it ends, and relays its verdict."""
    install_world_case(case, world)
    if os.path.lexists(LAUNCH_SOCKET):
        # Only a killed supervisor of an earlier, already failed case leaves its socket.
        os.unlink(LAUNCH_SOCKET)
    manager.answered = 0
    verdict_r, verdict_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(verdict_r)
            problems = judge(case, supervise(case, world))
            os.write(verdict_w, ("; ".join(problems) or "ok").encode())
            code = 0
        except BaseException as error:
            os.write(verdict_w, f"supervisor error: {error!r}".encode())
        finally:
            os._exit(code)
    os.close(verdict_w)
    deadline = time.monotonic() + CASE_TIMEOUT
    reaped = False
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([manager.listener], [], [], 0.05)
            if readable:
                conn, _ = manager.listener.accept()
                with conn:
                    manager.serve(conn, case, pid, deadline)
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                os.waitpid(pid, 0)
                reaped = True
                break
        verdict = os.read(verdict_r, 4096).decode() if reaped else "timed out"
    finally:
        if not reaped:
            kill_unit()
            kill_and_reap(pid)
        os.close(verdict_r)
    kill_unit()
    if verdict == "ok" and manager.answered != case.bus:
        verdict = f"the manager answered {manager.answered} calls, want {case.bus}"
    if verdict != "ok":
        raise CaseFailed(f"{case.name}: {verdict}")
    return case.name


def kill_unit():
    """Kills anything left in the unit subtree (`cgroup.kill`) and waits for it to empty."""
    write(f"{CGROUP}{UNIT}/cgroup.kill", "1")
    deadline = time.monotonic() + STEP_TIMEOUT
    while any(read(f"{CGROUP}{UNIT}/{leaf}/cgroup.procs") for leaf in ("supervisor", "actor/process")):
        if time.monotonic() > deadline:
            raise Refused("the unit subtree did not empty")
        while True:
            try:
                if os.waitpid(-1, os.WNOHANG)[0] == 0:
                    break
            except ChildProcessError:
                break
        time.sleep(0.02)


# ---------------------------------------------------------------------------
# The isolated world, built by PID 1 of the new PID namespace.

def build_world(b1_image, probe_image):
    fresh = []
    for candidates in FRESH_MOUNTS:
        target = mount_target(candidates, os.path.isdir)
        if target is None:
            raise Refused(f"no mount point for {candidates[0]}")
        fresh.append(target)
    for syscall, args in isolation_calls(fresh):
        syscall(*args)
    info = read("/proc/self/mountinfo")
    if not private_root(info) or not all(fresh_private(info, p, "tmpfs") for p in fresh):
        raise Refused("the fresh trees are not private tmpfs mounts")
    if not fresh_private(info, CGROUP, "cgroup2") or not fresh_private(info, "/proc", "proc"):
        raise Refused("procfs or cgroup2 is not a fresh private mount")
    # Proven fresh and empty before the first write.
    if any(os.listdir(p) for p in fresh) or os.path.lexists("/run/arxcovo") or os.path.lexists(LIBEXEC):
        raise Refused("trees are not fresh")
    if read("/proc/self/cgroup") != "0::/\n" or not os.path.isdir(f"{CGROUP}{UNIT}/actor/process"):
        raise Refused("not at the scratch cgroup namespace root")

    for d in (LIBEXEC, SYSTEMD_SYSTEM + "/arxd.service.d", "/run/systemd/units", SCRATCH,
              os.path.dirname(LAUNCH_SOCKET)):
        os.makedirs(d, mode=0o755, exist_ok=True)
    os.chmod(os.path.dirname(LAUNCH_SOCKET), 0o700)
    world = {"b1_image": b1_image, "probe": open(probe_image, "rb").read(), "loader": open("/usr/bin/true", "rb").read()}
    if not wire.dynamic_loader_elf(world["loader"]) or wire.dynamic_loader_elf(world["probe"]):
        raise Refused("the loader fixture must name an interpreter and the probe must not")
    world["b1"] = wire.sha256(open(b1_image, "rb").read())
    world["invocation"] = secrets.token_bytes(16)
    world["installation"] = secrets.token_bytes(16)
    world["boot"] = wire.boot_id(read("/proc/sys/kernel/random/boot_id"))
    unit = b"[Service]\nExecStart=/usr/local/libexec/arxcovo/arxd\n"
    dropin = b"[Service]\nNoNewPrivileges=yes\n"
    place(wire.UNIT_PATH, unit, 0o644)
    place(wire.DROPIN_PATH, dropin, 0o644)
    world["unit_definition"] = wire.unit_definition(unit, dropin)
    os.symlink(world["invocation"].hex(), INVOCATION_LINK)
    return world


def held_image(case, world):
    """The bytes installed as the held `arxd`; only this differs between the arxd cases."""
    if case.arxd == "wrong":
        with open(world["b1_image"], "rb") as f:
            return f.read()
    return {"probe": world["probe"], "writable": world["probe"], "loader": world["loader"]}[case.arxd]


def install_world_case(case, world):
    """The release this case runs: the held arxd, the supervisor image and the manifest.

    The supervisor image and the release's `arxd` digest are always the valid static-PIE
    probe, so record 2 verifies in every case; an arxd case changes only the held target."""
    world["arxd"] = wire.sha256(world["probe"])
    place(SUPERVISOR_IMAGE, world["probe"], 0o755)
    held = held_image(case, world)
    place(ARXD_PATH, held, 0o775 if case.arxd == "writable" else 0o755)
    manifest = wire.manifest(world["b1"], wire.sha256(b"arx-lookup placeholder"), world["arxd"])
    place(MANIFEST_PATH, manifest, 0o644)
    world["release"] = wire.sha256(manifest)
    place(PROBE_MODE, case.probe.encode(), 0o644)


def init_main(b1_image, probe_image):
    """PID 1 of the new PID namespace."""
    world = build_world(b1_image, probe_image)
    manager = Manager(world)
    failed = []
    for case in CASES:
        # A failed verdict is reported and the next case runs; anything else (the unit
        # subtree not emptying, a broken world) still aborts the whole run.
        try:
            print(f"PASS {run_case(case, world, manager)}", flush=True)
        except CaseFailed as failure:
            failed.append(case.name)
            print(f"FAIL {failure}", flush=True)
    if failed:
        raise Refused(f"{len(failed)} of {len(CASES)} cases failed: {'; '.join(failed)}")
    print(f"PASS arxcovo-b1 privileged transition: {len(CASES)} cases, 0 skipped", flush=True)


# ---------------------------------------------------------------------------
# The host side: guards, the scratch cgroup, one isolated child, cleanup.

def scratch_cgroup():
    return f"{CGROUP}/arxcovo-b1-harness-{os.environ['GITHUB_RUN_ID']}-{os.getpid()}"


def make_cgroups(root):
    os.mkdir(root)
    for leaf in ("arxd.service", "arxd.service/supervisor", "arxd.service/actor", "arxd.service/actor/process"):
        os.mkdir(f"{root}/{leaf}")


def remove_cgroups(root):
    if not os.path.isdir(root):
        return
    write(f"{root}/cgroup.kill", "1")
    for leaf in ("arxd.service/actor/process", "arxd.service/actor", "arxd.service/supervisor", "arxd.service", ""):
        path = f"{root}/{leaf}".rstrip("/")
        for _ in range(250):
            try:
                os.rmdir(path)
                break
            except FileNotFoundError:
                break
            except OSError:
                time.sleep(0.02)


def isolated_child(root, b1_image, probe_image):
    """Joins the scratch cgroup, unshares mount, cgroup and PID namespaces and forks PID 1."""
    write(f"{root}/cgroup.procs", "0")
    checked(libc().unshare(CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWPID), "unshare")
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            init_main(b1_image, probe_image)
            code = 0
        except BaseException as error:
            print(f"FAIL {error}", flush=True)
        finally:
            sys.stdout.flush()
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    os._exit(os.waitstatus_to_exitcode(status))


def main(argv):
    if len(argv) != 3:
        raise SystemExit("usage: harness.py <static arxcovo-b1> <static probe>")
    problems = guard_problems(dict(os.environ), os.geteuid(), None)
    if problems:
        raise SystemExit("REFUSED b1_refusals guards: " + "; ".join(problems))
    if seccomp_mode(read("/proc/self/status")) != "0":
        raise SystemExit("REFUSED b1_refusals: the harness itself is filtered")
    b1_image, probe_image = (os.path.realpath(p) for p in argv[1:])
    if not os.path.isfile("/usr/bin/true"):
        raise SystemExit("REFUSED b1_refusals: no dynamic loader ELF fixture")
    root = scratch_cgroup()
    make_cgroups(root)
    pid = None
    try:
        pid = os.fork()
        if pid == 0:
            try:
                isolated_child(root, b1_image, probe_image)
            finally:
                os._exit(1)
        deadline = time.monotonic() + TOTAL_TIMEOUT
        while os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if time.monotonic() > deadline:
                raise SystemExit("REFUSED b1_refusals: the isolated run timed out")
            time.sleep(0.1)
        _, status = os.waitpid(pid, 0)
        pid = None
        if os.waitstatus_to_exitcode(status) != 0:
            raise SystemExit("REFUSED b1_refusals: a case failed")
    finally:
        if pid is not None:
            write(f"{root}/cgroup.kill", "1")
            kill_and_reap(pid)
        remove_cgroups(root)


if __name__ == "__main__":
    main(sys.argv)
