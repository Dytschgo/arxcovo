"""Host entry point for ADR 0101's two disposable, test-linked NSS boots.

The trusted staging job calls run_pair(inputs, started_ns=..., deadline_ns=...)
in-process. Take time.monotonic_ns() BEFORE build/staging. Use the same absolute
deadline for all phases, including cleanup. Stage and qualify the runner, fixed
head, host tools, ELF/dependency closure and guest filesystems separately.
Keep the five read-only memfds open and exclusively held throughout this call.
Supply independent binary SHA-256 pins, never pins learned from the guest.
runtime is a private absolute job directory containing ld-linux-x86-64.so.2,
qemu-system-x86_64, lib/, modules/ and share/ (including bios-256k.bin and
the direct-boot ROM). verify_runtime(root, deadline_ns) must recheck that
pinned, alias-free closure before each launch, returning None or raising on drift.

For python3 -I -B boots.py set ARX_HOSTED_START_NS to that original timestamp.
Use stage.verified_inputs(started_ns, deadline_ns, roles=reviewed_bundle)
in the trusted job. The standalone adapter has no bundle and must refuse.
A staged input is usable only inside its original context and budget.
The guest initrd mounts vda as root and vdb at /etc/userdb (both ext4 ro,noload)
before starting PID 1. Keep writable runtime state in volatile guest storage.

Guest contract (one raw virtio port org.arxcovo.nss, never a console):
  guest -> READY
  host  -> ASCII A or B, 32 random bytes, and ONLY on B: pin[32], u32be
           length, exact prior bytes. Check SHA256(prior) == pin before use.
  guest -> same random bytes, exact CONTROL or CHANGED record below, then
           on A: u32be length and Outcome::Bound bytes
           on B: SHA256(random bytes || prior actually used) as 32 raw bytes
  host  -> ACK, then guest powers off. Require clean EOF and zero exit.
Records assert completed GuestBoot candidate AND service, final rendezvous
and independent per-call provider checks. Emit only after Bound / RefusedBoth.
The guest must derive each decision from the actual operation. No fallback,
debug output or failure record earns credit. This transport cannot establish
the truth of measurements inside the pinned guest by itself.
"""

from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import time

if sys.platform == "linux":
    import fcntl


BUDGET_NS = 780_000_000_000
REAP_NS = 2_000_000_000
ACCEL = "tcg,thread=single"
MAX_BINDING = 16 * 1024
# ServiceConfig::serialized(false) for guest_roles::drive at /work/arxcovo.
FIXTURE = bytes.fromhex("7fe1cfb74f627be1fad345923bed8c120933fe6c10154fe42e0e5327a00690df")
READY = b"ARXNSS1 READY\n"
ACK = b"ARXNSS1 ACK\n"
CONTROL = (
    b"A Bind=OK Revalidate=OK Preflight=OK "
    b"local=base candidate=base service=base observer=base custody=OK finish=OK\n"
)
CHANGED = (
    b"B Bind=Identity@Compare.Disagreement Preflight=PreflightFailed@Compare.Disagreement "
    b"local=base candidate=base service=alternate observer=alternate custody=OK finish=OK\n"
)


@dataclass(frozen=True)
class Blob:
    fd: int
    size: int
    sha256: bytes


@dataclass(frozen=True)
class Inputs:
    kernel: Blob
    initrd: Blob
    base: Blob
    control: Blob
    changed: Blob
    runtime: Path
    verify_runtime: Callable[[Path, int], None]


# A raw Inputs value (including a caller-supplied verification callback)
# cannot authorize a launch. Only the live staging context sets this binding.
_active = ContextVar("paired_nss_inputs", default=None)


class BootError(Exception):
    """Only fixed phase and failure labels may escape the harness."""

    def __init__(self, label, *, step=None, events=()):
        super().__init__(label)
        self.step = step
        self.events = events

    def diagnostics(self):
        # Render constants in a fixed order, never fragments or counts from
        # the guest. The live adapter independently checks the base label.
        if type(self.step) is not str or self.step not in _STEPS:
            return ""
        labels = ",".join(label for label in _EVENTS if label in self.events)
        result = f" step={self.step} console={labels or 'none'}"
        # One terminal observation per role. Never infer order across units or
        # reuse a candidate startup hint after the host has verified READY.
        for role, hints in _ROLE_HINTS.items():
            matches = [hint for hint in hints.values() if hint in self.events]
            if len(matches) != 1:
                continue
            hint = matches[0]
            if role == "candidate" and hint in _FAILURES and self.step != "READY":
                continue
            result += " " + hint
        return result

    def __str__(self):
        return super().__str__() + self.diagnostics()


def _require(ok, label):
    if not ok:
        raise BootError(label)


def _left(deadline):
    ns = deadline - time.monotonic_ns()
    if ns <= 0:
        raise TimeoutError
    return ns / 1_000_000_000


def _host():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64", "platform")
    for ids in (os.getresuid(), os.getresgid()):
        _require(len(set(ids)) == 1 and ids[0] != 0, "identity")
    _require(0 not in os.getgroups(), "identity")
    with open("/proc/self/status", "rb") as status:
        fields = dict(line.split(b":", 1) for line in status.read(65536).splitlines()
                      if b":" in line)
    for key in (b"CapInh", b"CapPrm", b"CapEff", b"CapAmb"):
        _require(int(fields[key], 16) == 0, "capabilities")


def _runtime(root):
    _require(root.is_absolute() and root.resolve(strict=True) == root
             and root.is_dir() and root.stat().st_uid == os.getuid()
             and not root.stat().st_mode & 0o077
             and not any(c in str(root) for c in ":;$"), "runtime")


def _verify(blob, deadline, *, disk):
    fd = blob.fd
    _require(type(fd) is int and fd >= 3 and type(blob.size) is int
             and 0 < blob.size <= 4 * 1024**3
             and type(blob.sha256) is bytes and len(blob.sha256) == 32, "descriptor")
    _require(os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:"), "backing")
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
    _require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
             and fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals, "seals")
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 0
             and info.st_size == blob.size, "size")
    if disk:
        _require(blob.size % 512 == 0 and os.pread(fd, 2, 1024 + 56) == b"\x53\xef", "ext4")
    digest = hashlib.sha256()
    offset = 0
    while offset < blob.size:
        _left(deadline)
        chunk = os.pread(fd, min(1024**2, blob.size - offset), offset)
        _require(chunk, "short input")
        digest.update(chunk)
        offset += len(chunk)
    _require(digest.digest() == blob.sha256, "digest")


def _command(inputs, source, channel):
    root = inputs.runtime
    argv = [
        root / "ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", root / "lib",
        root / "qemu-system-x86_64", "-L", root / "share", "-bios", root / "share/bios-256k.bin",
        "-no-user-config", "-nodefaults", "-no-reboot", "-display", "none", "-nic", "none",
        "-serial", "stdio", "-parallel", "none", "-monitor", "none",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-machine", "pc", "-accel", ACCEL, "-cpu", "max", "-smp", "1", "-m", "1024M",
        "-kernel", f"/proc/self/fd/{inputs.kernel.fd}",
        "-initrd", f"/proc/self/fd/{inputs.initrd.fd}",
        "-append", "ro root=/dev/vda rootfstype=ext4 rootflags=noload panic=1 "
                   "console=ttyS0,115200n8 loglevel=7 systemd.log_target=console "
                   "systemd.log_level=info systemd.log_color=no systemd.show_status=yes",
        "-chardev", f"socket,id=proof,fd={channel},server=off",
        # Linux names /dev/vport0p1 by global virtio index and port number.
        # Keep the controller below both disks in PCI slot order.
        "-device", "virtio-serial-pci,addr=0x4",
        "-device", "virtserialport,chardev=proof,name=org.arxcovo.nss,nr=1",
    ]
    for index, disk in enumerate((inputs.base, source), 1):
        argv.extend([
            "-add-fd", f"fd={disk.fd},set={index}",
            "-drive", f"if=none,id=d{index},file=/dev/fdset/{index},format=raw,readonly=on",
            "-device", f"virtio-blk-pci,drive=d{index},addr=0x{index + 4}",
        ])
    return argv, (inputs.kernel.fd, inputs.initrd.fd, inputs.base.fd, source.fd, channel)


_STEPS = ("launch", "READY", "challenge-send", "challenge-echo", "decision",
          "binding-size", "binding", "receipt", "ACK", "EOF", "clean-exit")
_MARKERS = {
    "kernel": (b"Linux version ",),
    "initrd": (b"Run /init as init process",),
    "base-mounted": (b"EXT4-fs (vda): mounted",),
    "source-mounted": (b"EXT4-fs (vdb): mounted",),
    "mount-failed": (b"EXT4-fs error", b"Unable to mount root", b"Failed to mount"),
    "panic": (b"Kernel panic", b"Attempted to kill init", b"No working init found"),
    "out-of-memory": (b"Out of memory:", b"oom-kill:", b"Killed process "),
    "systemd": (b"systemd[1]:", b"running in system mode"),
    "manager-failed": (b"Failed to allocate manager", b"Failed to initialize manager",
                       b"Failed to start manager", b"Freezing execution", b"Failed to load default target",
                       b"Failed to queue default target", b"Failed to start default target",
                       b"Failed to enqueue"),
    "unit-missing": (b".service not found", b".socket not found", b".target not found",
                     b"not found, ignoring", b"Failed to load unit", b".service not loaded"),
    "dependency-failed": (b"Dependency failed", b"failed with result 'dependency'"),
    "target": (b"Reached target default.target", b"Reached target Paired account proof"),
    "poweroff": (b"Powering off", b"Power down"),
}
_UNITS = {
    "bus": b"dbus.service", "userdb": b"systemd-userdbd.service",
    "port": b"arx-candidate.socket", "observer": b"arx-observer.service",
    "lookup": b"arx-lookup.service", "candidate": b"arx-candidate.service",
}
_STATES = {
    "starting": (b"Starting ",),
    "started": (b"Started ", b"Listening on "),
    "missing": (b"not found", b"not loaded", b"Failed to load"),
    "credentials": (b"/USER", b"/GROUP", b"step USER", b"step GROUP", b"Failed to determine user"),
    "exec": (b"/EXEC", b"step EXEC", b"Failed to execute"),
    "failed": (b"Failed", b"failed", b"Main process exited", b"timed out", b"[FAILED]", b"/FAILURE"),
    "stopped": (b"Stopped ", b"Closed ", b"Deactivated successfully", b"Stopping "),
}
_EVENTS = ("serial", *_MARKERS, *(f"{unit}-{state}" for unit in _UNITS for state in _STATES),
           "long-line", "overflow")

# PID 1 exit status is advisory. Neither status text nor a parsed number
# leaves this parser. The clock describes startup refusals only.
_GATES = ("entry", "exec-guard", "bus-socket", "boot-id", "mounts", "handles", "accounts",
          "userdb", "packages", "units", "candidate-hash", "gnu-hash", "recheck",
          "bus-discovery", "manager", "port")
_CLOCK = ("refused-0-5s", "refused-5-30s", "refused-30-60s", "refused-60-150s",
          "expired-150s-plus", "unknown")
_STAGES = (
    "challenge-read", "challenge-received", "wait-monitor", "wait-witness", "wait-lookup",
    "listen", "monitor", "peer", "bind", "revalidate", "preflight", "witness", "finish",
    "binding-check", "response", "ack", "observer-listen", "observer-control",
    "observer-peer", "observer-witness", "observer-finish", "service-start",
    "service-accept", "exchange",
)
_ROLE_STAGES = {
    "candidate": {*range(102, 107), *range(108, 118), 125},
    "lookup": {104, *range(107, 115), 123, 124},
    "observer": {108, *range(118, 123)},
}
_BUS_STEPS = (
    "socket-path", "socket-open", "socket-connect", "peer-credentials", "peer-check",
    "auth-external-send", "auth-external-reply", "negotiate-fd", "hello-send", "hello-reply",
    "name-acquired", "get-id", "get-name-owner", "get-connection-unix-process-id",
    "verify-pid-one", "get-connection-unix-user", "verify-root", "get-name-owner-recheck",
)
_BUS_ERRNOS = ("none", "access", "unavailable", "other")
# Fixed labels for a main process that systemd reports as killed. No signal
# number or name leaves the parser. Numbers outside 1..=64 give no hint.
_SIGNALS = {9: "kill", 15: "term", 6: "abrt"}
_SIGNAL_MAX = 64


def _lookup_hints(hints):
    # ADR 0101 option 1: only the fixed static lookup pair passes entry. A
    # matched pair in systemd's dynamic range (a DynamicUser= allocation) has
    # its own entry refusal. No numeric ID is transported.
    for code, hint in list(hints.items()):
        if 82 <= code <= 87 or 94 <= code <= 99:
            # Discovery now has its own codes. Only candidate uses the port.
            del hints[code]
            continue
        identity = "other" if code < 10 else "fixed"
        hints[code] = f"{hint} lookup_uid_gid={identity}"
    hints[100] = "lookup_gate=entry lookup_uid_gid=dynamic-range"
    # The sole socket address and AUTH mechanism are fixed by the guest.
    # A failed send cannot establish receipt, even on a connected stream.
    auth = "not-started"
    for index, step in enumerate(_BUS_STEPS):
        if step == "auth-external-send":
            auth = "send-unconfirmed"
        elif step == "auth-external-reply":
            auth = "sent-unconfirmed"
        elif step == "negotiate-fd":
            auth = "accepted"
        for offset, error in enumerate(_BUS_ERRNOS):
            hints[128 + index * 4 + offset] = (
                f"lookup_gate=bus-discovery lookup_step={step} lookup_errno={error} "
                f"lookup_auth={auth} lookup_uid_gid=fixed lookup_path=/run/dbus/system_bus_socket"
            )


# Gates a role's sealed entry point never sets (guest_live.rs). The observer
# stops after bus discovery: it opens no manager session and never the port.
_UNREACHABLE_GATES = {"observer": ("manager", "port")}


def _role_hints(role):
    clock_key = "guest_clock" if role == "candidate" else f"{role}_clock"
    skip = _UNREACHABLE_GATES.get(role, ())
    hints = {4 + 6 * i + j: f"{role}_gate={gate} {clock_key}={clock}"
             for i, gate in enumerate(_GATES) if gate not in skip
             for j, clock in enumerate(_CLOCK)}
    for status, stage in enumerate(_STAGES, 102):
        if status not in _ROLE_STAGES[role]:
            continue
        hint = f"{role}_stage={stage}"
        # The guest latches receipt before starting control. The generic
        # exchange status may also occur while writing READY.
        if role == "candidate" and stage not in ("challenge-read", "exchange"):
            hint += " candidate_challenge=received"
        hints[status] = hint
    if role == "lookup":
        _lookup_hints(hints)
    # Terminal states with no claim about receipt, identity or gate. libtest
    # exits 101 on a panic. A signal can arrive at any point, including
    # before entry or after READY, so neither is a startup refusal.
    hints[101] = f"{role}_stage=panic"
    for name in (*_SIGNALS.values(), "other"):
        hints[f"signal-{name}"] = f"{role}_signal={name}"
    return hints


_ROLE_HINTS = {role: _role_hints(role) for role in ("candidate", "lookup", "observer")}
_FAILURES = frozenset(_ROLE_HINTS["candidate"][code] for code in range(4, 100))
# feed() consumes LF. A tty with ONLCR can turn systemd's CRLF into CR CR LF.
_EXIT = re.compile(rb"(?:^|[ \t])arx-(candidate|lookup|observer)\.service: Main process exited, "
                   rb"code=(exited|killed), status=([1-9][0-9]{0,2})/(?:n/a|[A-Z0-9_-]+)\r{0,2}$")


def _exit_key(code, number):
    if code == b"exited":
        return number
    if number <= _SIGNAL_MAX:
        return "signal-" + _SIGNALS.get(number, "other")
    return None


class _Console:
    """Advisory serial hints only. Never decode, persist or forward a line."""

    LIMIT = 512 * 1024
    LINE = 1024

    def __init__(self):
        self.events = set()
        self.remaining = self.LIMIT
        self.partial = b""
        self.dropping = False

    def feed(self, chunk):
        self.events.add("serial")
        if len(chunk) > self.remaining:
            self.events.add("overflow")
        if not self.remaining:
            return
        chunk = chunk[:self.remaining]
        self.remaining -= len(chunk)
        parts = chunk.split(b"\n")
        for i, part in enumerate(parts):
            if len(self.partial) + len(part) > self.LINE:
                self.events.add("long-line")
                self.dropping = True
            if not self.dropping:
                self.partial += part
            if i < len(parts) - 1:
                if not self.dropping and self.partial:
                    self._line(self.partial)
                self.partial = b""
                self.dropping = False
        if not self.remaining:
            self.partial = b""

    def _line(self, line):
        match = _EXIT.search(line)
        if match:
            role = match[1].decode("ascii")
            hint = _ROLE_HINTS[role].get(_exit_key(match[2], int(match[3])))
            if hint is not None:
                self.events.add(hint)
        for label, markers in _MARKERS.items():
            if any(marker in line for marker in markers):
                self.events.add(label)
        for unit, name in _UNITS.items():
            if name in line:
                for state, markers in _STATES.items():
                    if any(marker in line for marker in markers):
                        self.events.add(f"{unit}-{state}")


class _Transport:
    """Multiplex a private stdout pipe with proof I/O under one cutoff."""

    # One default Linux pipe buffer. After proof EOF or child exit, a serial
    # burst can leave the last marker behind the single per-turn read.
    CHUNK = 4096
    FINAL = 64 * 1024

    def __init__(self, stop):
        self.stop = stop
        self.step = "launch"
        self.console = _Console()
        self.pipe = None

    def _drain(self):
        # One bounded read per turn, even under a continuous flood. After
        # the inspection cap discard further bytes so QEMU cannot block.
        chunk = self.pipe.read(self.CHUNK)
        if chunk == b"":
            self.pipe = None
        elif chunk:
            self.console.feed(chunk)

    def _final_drain(self):
        # Diagnostics only: at most FINAL bytes in at most FINAL // CHUNK
        # zero-timeout polls and nonblocking reads. Stop at EAGAIN, EOF or
        # the transport cutoff, which keeps the cleanup reserve. Never wait
        # and never raise, so the proof failure reason stays unchanged.
        budget = self.FINAL
        for _ in range(self.FINAL // self.CHUNK):
            if self.pipe is None or budget <= 0 or time.monotonic_ns() >= self.stop:
                return
            try:
                if not select.select([self.pipe], [], [], 0)[0]:
                    return
                chunk = self.pipe.read(min(self.CHUNK, budget))
            except (OSError, ValueError):
                return
            if chunk is None:
                return
            if chunk == b"":
                self.pipe = None
                return
            budget -= len(chunk)
            self.console.feed(chunk)

    def _ready(self, stream, *, writing=False):
        while True:
            readers = [] if writing else [stream]
            if self.pipe is not None:
                readers.append(self.pipe)
            read, write, _ = select.select(readers, [stream] if writing else [], [], _left(self.stop))
            if not read and not write:
                raise TimeoutError
            _left(self.stop)
            if self.pipe in read:
                self._drain()
            if stream in read or stream in write:
                _left(self.stop)
                return

    def recv(self, stream, count, step):
        self.step = step
        while True:
            self._ready(stream)
            try:
                chunk = stream.recv(count)
            except BlockingIOError:
                continue
            _left(self.stop)
            if not chunk:
                self._final_drain()
            return chunk

    def read(self, stream, count, step):
        data = bytearray()
        while len(data) < count:
            chunk = self.recv(stream, count - len(data), step)
            _require(chunk, "truncated")
            data.extend(chunk)
        return bytes(data)

    def send(self, stream, data, step):
        self.step = step
        pending = memoryview(data)
        while pending:
            self._ready(stream, writing=True)
            try:
                sent = stream.send(pending)
            except BlockingIOError:
                continue
            _left(self.stop)
            _require(sent, "truncated")
            pending = pending[sent:]

    def wait(self, proc):
        self.step = "clean-exit"
        while self.pipe is not None and proc.poll() is None:
            if select.select([self.pipe], [], [], min(0.05, _left(self.stop)))[0]:
                self._drain()
        # The child has exited: collect the serial output it left behind.
        self._final_drain()
        _require(proc.wait(timeout=_left(self.stop)) == 0, "exit")
        _left(self.stop)


@dataclass(frozen=True, repr=False)
class _Binding:
    raw: bytes
    pin: bytes


def _exchange(stream, prior, deadline):
    """Socket-only entry used by the Rust guest-channel integration test."""
    stream.setblocking(False)
    return _exchange_with_transport(stream, prior, _Transport(deadline))


def _exchange_with_transport(stream, prior, transport):
    _require(transport.read(stream, len(READY), "READY") == READY, "ready")
    transport.step = "challenge-send"
    nonce = os.urandom(32)
    request = b"A" + nonce
    if prior is not None:
        _require(hashlib.sha256(prior.raw).digest() == prior.pin == FIXTURE, "prior")
        request = b"B" + nonce + prior.pin + len(prior.raw).to_bytes(4, "big") + prior.raw
    transport.send(stream, request, "challenge-send")
    _require(transport.read(stream, 32, "challenge-echo") == nonce, "challenge")
    record = CONTROL if prior is None else CHANGED
    _require(transport.read(stream, len(record), "decision") == record, "decision")
    if prior is None:
        size = int.from_bytes(transport.read(stream, 4, "binding-size"), "big")
        _require(0 < size <= MAX_BINDING, "binding size")
        raw = transport.read(stream, size, "binding")
        pin = hashlib.sha256(raw).digest()
        _require(pin == FIXTURE, "binding")
        prior = _Binding(raw, pin)
    else:
        proof = hashlib.sha256(nonce + prior.raw).digest()
        _require(transport.read(stream, 32, "receipt") == proof, "receipt")
    transport.send(stream, ACK, "ACK")
    _require(transport.recv(stream, 1, "EOF") == b"", "trailing data")
    return prior


def _boot(inputs, source, prior, deadline, transport):
    root = inputs.runtime
    host, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with host, guest:
        argv, fds = _command(inputs, source, guest.fileno())
        host.setblocking(False)
        _left(transport.stop)
        proc = subprocess.Popen(
            argv, pass_fds=fds, close_fds=True, start_new_session=True, cwd=root,
            env={"LC_ALL": "C", "HOME": str(root), "QEMU_MODULE_DIR": str(root / "modules")},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        )
        with proc.stdout:
            try:
                guest.close()
                transport.pipe = proc.stdout
                os.set_blocking(proc.stdout.fileno(), False)
                result = _exchange_with_transport(host, prior, transport)
                transport.wait(proc)
                return result
            finally:
                transport.console.partial = b""
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=max(0, deadline - time.monotonic_ns()) / 1_000_000_000)


def run_pair(inputs: Inputs, *, started_ns: int, deadline_ns: int) -> dict:
    """Return only sanitized evidence after both clean exits. Raise BootError on failure."""
    phase = "admission"
    transport = None
    try:
        _require(type(started_ns) is int and type(deadline_ns) is int
                 and 0 < started_ns <= time.monotonic_ns()
                 and started_ns < deadline_ns <= started_ns + BUDGET_NS, "budget")
        stop = deadline_ns - REAP_NS
        _left(stop)
        _host()
        active = _active.get()
        _require(active is not None and active[0] is inputs
                 and active[1:] == (started_ns, deadline_ns), "unstaged inputs")
        root = inputs.runtime
        blobs = (inputs.kernel, inputs.initrd, inputs.base, inputs.control, inputs.changed)
        _require(len({b.fd for b in blobs}) == len(blobs)
                 and len({b.sha256 for b in blobs}) == len(blobs), "duplicate input")
        result = {}
        prior = None
        for name, source in (("A", inputs.control), ("B", inputs.changed)):
            phase = name + " inputs"
            transport = None
            _left(stop)
            _runtime(root)
            try:
                verified = inputs.verify_runtime(root, stop)
            except TimeoutError:
                raise
            except Exception:
                raise BootError("runtime") from None
            _require(verified is None, "runtime")
            for i, blob in enumerate(blobs):
                _verify(blob, stop, disk=i >= 2)
            phase = name + " transport"
            transport = _Transport(stop)
            prior = _boot(inputs, source, prior, deadline_ns, transport)
            _left(stop)
            result[name] = {
                "elapsed_ms": (time.monotonic_ns() - started_ns) // 1_000_000,
                "record": (CONTROL if name == "A" else CHANGED).decode("ascii").strip(),
                "verified_sha256": [b.sha256.hex() for b in (*blobs[:3], source)],
            }
        return result
    except (TimeoutError, subprocess.TimeoutExpired):
        reason = "deadline"
    except BootError as exc:
        reason = str(exc)
    except Exception:
        reason = "unavailable"
    if transport is not None:
        raise BootError(f"{phase} {reason}", step=transport.step, events=transport.console.events)
    raise BootError(f"{phase} {reason}")


def _stage():
    here = Path(__file__).resolve().parent
    path = here / "stage.py"
    _require(sys.flags.isolated and path.is_file() and not path.is_symlink(), "stage")
    sys.path.insert(0, str(here))
    import stage

    _require(Path(stage.__file__) == path, "stage")
    return stage.verified_inputs


def main():
    """Standalone adapter. Staging failures never publish paths or child diagnostics."""
    try:
        _host()
        start = int(os.environ["ARX_HOSTED_START_NS"])
        deadline = start + BUDGET_NS
        _require(0 < start <= time.monotonic_ns(), "start")
        _left(deadline - REAP_NS)
        verified_inputs = _stage()
        with verified_inputs(start, deadline) as inputs:
            try:
                evidence = run_pair(inputs, started_ns=start, deadline_ns=deadline)
            except BootError as exc:
                print(str(exc), file=sys.stderr)
                return 1
        _left(deadline)
    except Exception:
        print("paired NSS staging unavailable", file=sys.stderr)
        return 1
    print(json.dumps(evidence, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.modules["boots"] = sys.modules[__name__]
    sys.exit(main())
