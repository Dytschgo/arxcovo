"""Host side of the two Proof 3 guest boots. Disposable x86-64 TCG guests.

Boot A attaches the control account image (agreement) and boot B the changed
one (disagreement). Both boots use the same sealed kernel, initrd and root
under the one hosted deadline; only the `vdb` account disk differs. Before
each boot the runtime and all five seals are verified again.

Guest contract (one raw virtio port `org.arxcovo.entry_proof`, never a console):
  guest -> READY
  host  -> 32 random bytes
  guest -> the same 32 bytes, u32be length, the JSON summary, DONE
  host  -> ACK, then the guest powers off. Require clean EOF and zero exit.

The summary holds observations only. `evidence.evaluate` decides every case.
Failure labels are fixed host strings; no guest byte reaches them.
"""

from contextvars import ContextVar
from dataclasses import dataclass
from collections.abc import Callable
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

if __package__:
    from . import pinned
else:
    import pinned

boots = pinned.boots

# Frozen with the proof 2 harness (ADR 0101 keeps BUDGET_NS = 780 s).
BUDGET_NS = boots.BUDGET_NS
REAP_NS = boots.REAP_NS
ACCEL = boots.ACCEL
PORT = "org.arxcovo.entry_proof"
READY = b"ARXENTRY1 READY\n"
DONE = b"ARXENTRY1 DONE\n"
ACK = b"ARXENTRY1 ACK\n"
NONCE = 32
MAX_SUMMARY = 256 * 1024
# No locale or systemd.setenv= on the command line (ADR 0101, LANG row).
APPEND = ("ro root=/dev/vda rootfstype=ext4 rootflags=noload panic=1 "
          "console=ttyS0,115200n8 loglevel=7 systemd.log_target=console "
          "systemd.log_level=info systemd.log_color=no systemd.show_status=yes")


class ProofError(Exception):
    """Only fixed labels escape the harness."""

    def __init__(self, label):
        super().__init__(label)
        self.label = label


def _require(ok, label):
    if not ok:
        raise ProofError(label)


@dataclass(frozen=True)
class Inputs:
    kernel: "boots.Blob"
    initrd: "boots.Blob"
    root: "boots.Blob"
    control: "boots.Blob"
    changed: "boots.Blob"
    runtime: Path
    verify_runtime: Callable[[Path, int], None]


# Only harness.staged() binds launchable inputs to their original budget.
_active = ContextVar("entry_proof_inputs", default=None)


# (phase, attached account image) in boot order.
BOOTS = (("A", "control"), ("B", "changed"))


def command(inputs, accounts, channel):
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
        "-append", APPEND,
        "-chardev", f"socket,id=proof,fd={channel},server=off",
        # Linux names /dev/vport0p1 by global virtio index and port number.
        # Keep the controller below both disks in PCI slot order.
        "-device", "virtio-serial-pci,addr=0x4",
        "-device", f"virtserialport,chardev=proof,name={PORT},nr=1",
    ]
    # The frozen initramfs mounts vda as / and vdb at /etc/userdb.
    _require(accounts in (inputs.control, inputs.changed), "accounts")
    for index, disk in enumerate((inputs.root, accounts), 1):
        argv.extend([
            "-add-fd", f"fd={disk.fd},set={index}",
            "-drive", f"if=none,id=d{index},file=/dev/fdset/{index},format=raw,readonly=on",
            "-device", f"virtio-blk-pci,drive=d{index},addr=0x{index + 4}",
        ])
    return argv, (inputs.kernel.fd, inputs.initrd.fd, inputs.root.fd, accounts.fd, channel)


def exchange(stream, transport):
    """Return (nonce, raw summary). The transport bounds every read and write."""
    _require(transport.read(stream, len(READY), "READY") == READY, "ready")
    nonce = os.urandom(NONCE)
    transport.send(stream, nonce, "challenge-send")
    _require(transport.read(stream, NONCE, "challenge-echo") == nonce, "challenge")
    size = int.from_bytes(transport.read(stream, 4, "summary-size"), "big")
    _require(0 < size <= MAX_SUMMARY, "summary size")
    raw = transport.read(stream, size, "summary")
    _require(transport.read(stream, len(DONE), "done") == DONE, "done")
    transport.send(stream, ACK, "ACK")
    _require(transport.recv(stream, 1, "EOF") == b"", "trailing data")
    return nonce, raw


def _boot(inputs, accounts, deadline, transport):
    root = inputs.runtime
    host, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with host, guest:
        argv, fds = command(inputs, accounts, guest.fileno())
        host.setblocking(False)
        boots._left(transport.stop)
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
                result = exchange(host, transport)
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


# Serial markers are advisory diagnostics. Only these fixed names leave.
_MARKERS = ("kernel", "initrd", "base-mounted", "source-mounted", "mount-failed", "panic",
            "out-of-memory", "systemd", "manager-failed", "unit-missing", "dependency-failed",
            "poweroff", "overflow", "long-line")


def _console(transport):
    if transport is None:
        return ""
    seen = [name for name in _MARKERS if name in transport.console.events]
    return f" step={transport.step if transport.step in _STEPS else 'other'} console={','.join(seen) or 'none'}"


_STEPS = ("launch", "READY", "challenge-send", "challenge-echo", "summary-size", "summary",
          "done", "ACK", "EOF", "clean-exit")


def _check(inputs, stop):
    """Runtime and all five seals, verified again before each boot."""
    boots._runtime(inputs.runtime)
    try:
        verified = inputs.verify_runtime(inputs.runtime, stop)
    except TimeoutError:
        raise
    except Exception:
        raise ProofError("runtime") from None
    _require(verified is None, "runtime")
    blobs = (inputs.kernel, inputs.initrd, inputs.root, inputs.control, inputs.changed)
    for i, blob in enumerate(blobs):
        boots._verify(blob, stop, disk=i >= 2)


def run(inputs: Inputs, *, started_ns: int, deadline_ns: int):
    """Return {phase: (nonce, raw summary)} after two clean guest exits.

    Both boots must complete under the one deadline; anything else raises
    ProofError naming the boot. No boot is evaluated here.
    """
    transport = None
    phase = "A"
    try:
        _require(type(started_ns) is int and type(deadline_ns) is int
                 and 0 < started_ns <= time.monotonic_ns()
                 and started_ns < deadline_ns <= started_ns + BUDGET_NS, "budget")
        stop = deadline_ns - REAP_NS
        boots._left(stop)
        boots._host()
        active = _active.get()
        _require(active is not None and active[0] is inputs
                 and active[1:] == (started_ns, deadline_ns), "unstaged inputs")
        blobs = (inputs.kernel, inputs.initrd, inputs.root, inputs.control, inputs.changed)
        _require(len({b.fd for b in blobs}) == len(blobs)
                 and len({b.sha256 for b in blobs}) == len(blobs), "duplicate input")
        results = {}
        for phase, name in BOOTS:
            _check(inputs, stop)
            transport = boots._Transport(stop)
            results[phase] = _boot(inputs, getattr(inputs, name), deadline_ns, transport)
            transport = None
        return results
    except (TimeoutError, subprocess.TimeoutExpired):
        reason = "deadline"
    except ProofError as error:
        reason = error.label
    except boots.BootError as error:
        # The frozen transport and blob checks raise their own fixed labels.
        reason = error.args[0] if error.args and type(error.args[0]) is str else "boot"
    except Exception:
        reason = "unavailable"
    raise ProofError(f"boot {phase} {reason}{_console(transport)}")


if __name__ == "__main__":
    sys.exit("protocol.py has no standalone entry; run live.py")
