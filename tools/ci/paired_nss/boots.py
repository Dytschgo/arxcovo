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
        "-serial", "none", "-parallel", "none", "-monitor", "none",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-machine", "pc", "-accel", "tcg,thread=single", "-cpu", "max", "-smp", "1", "-m", "1024M",
        "-kernel", f"/proc/self/fd/{inputs.kernel.fd}",
        "-initrd", f"/proc/self/fd/{inputs.initrd.fd}",
        "-append", "ro root=/dev/vda rootfstype=ext4 rootflags=noload panic=1",
        "-chardev", f"socket,id=proof,fd={channel},server=off",
        "-device", "virtio-serial-pci,addr=0x7",
        "-device", "virtserialport,chardev=proof,name=org.arxcovo.nss",
    ]
    for index, disk in enumerate((inputs.base, source), 1):
        argv.extend([
            "-add-fd", f"fd={disk.fd},set={index}",
            "-drive", f"if=none,id=d{index},file=/dev/fdset/{index},format=raw,readonly=on",
            "-device", f"virtio-blk-pci,drive=d{index},addr=0x{index + 4}",
        ])
    return argv, (inputs.kernel.fd, inputs.initrd.fd, inputs.base.fd, source.fd, channel)


def _read(stream, count, deadline):
    data = bytearray()
    while len(data) < count:
        stream.settimeout(_left(deadline))
        chunk = stream.recv(count - len(data))
        _require(chunk, "truncated")
        data.extend(chunk)
    return bytes(data)


@dataclass(frozen=True, repr=False)
class _Binding:
    raw: bytes
    pin: bytes


def _exchange(stream, prior, deadline):
    _require(_read(stream, len(READY), deadline) == READY, "ready")
    nonce = os.urandom(32)
    request = b"A" + nonce
    if prior is not None:
        _require(hashlib.sha256(prior.raw).digest() == prior.pin == FIXTURE, "prior")
        request = b"B" + nonce + prior.pin + len(prior.raw).to_bytes(4, "big") + prior.raw
    stream.settimeout(_left(deadline))
    stream.sendall(request)
    _require(_read(stream, 32, deadline) == nonce, "challenge")
    record = CONTROL if prior is None else CHANGED
    _require(_read(stream, len(record), deadline) == record, "decision")
    if prior is None:
        size = int.from_bytes(_read(stream, 4, deadline), "big")
        _require(0 < size <= MAX_BINDING, "binding size")
        raw = _read(stream, size, deadline)
        pin = hashlib.sha256(raw).digest()
        _require(pin == FIXTURE, "binding")
        prior = _Binding(raw, pin)
    else:
        proof = hashlib.sha256(nonce + prior.raw).digest()
        _require(_read(stream, 32, deadline) == proof, "receipt")
    stream.settimeout(_left(deadline))
    stream.sendall(ACK)
    stream.settimeout(_left(deadline))
    _require(stream.recv(1) == b"", "trailing data")
    return prior


def _boot(inputs, source, prior, deadline):
    stop = deadline - REAP_NS
    root = inputs.runtime
    host, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with host, guest:
        argv, fds = _command(inputs, source, guest.fileno())
        _left(stop)
        proc = subprocess.Popen(
            argv, pass_fds=fds, close_fds=True, start_new_session=True, cwd=root,
            env={"LC_ALL": "C", "HOME": str(root), "QEMU_MODULE_DIR": str(root / "modules")},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            guest.close()
            result = _exchange(host, prior, stop)
            _require(proc.wait(timeout=_left(stop)) == 0, "exit")
            _left(stop)
            return result
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=max(0, deadline - time.monotonic_ns()) / 1_000_000_000)


def run_pair(inputs: Inputs, *, started_ns: int, deadline_ns: int) -> dict:
    """Return only sanitized evidence after both clean exits. Raise BootError on failure."""
    phase = "admission"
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
            prior = _boot(inputs, source, prior, deadline_ns)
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
