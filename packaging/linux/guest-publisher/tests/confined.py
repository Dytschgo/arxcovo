#!/usr/bin/python3 -IB
"""Runs as the unit's test payload only on the disposable hosted runner."""
import errno
import os
from pathlib import Path
import socket
import sys
import time
import traceback

root = Path("/var/lib/arxcovo")
guest = root / "guest"


def diagnostic(kind, value, trace):
    # The shipped unit sends stderr to /dev/null. Keep test diagnostics
    # inside its only writable directory and publish them atomically.
    tmp = guest / "failure.tmp"
    tmp.write_text("".join(traceback.format_exception(kind, value, trace)))
    tmp.replace(guest / "failure")


sys.excepthook = diagnostic
for parent in ["/", "/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue", "/dev",
               "/run", "/etc", "/var/lib", root, "/run/arxcovo/installed/guest-export"]:
    try:
        with (Path(parent) / "arxcovo-denied").open("xb"):
            raise RuntimeError("write escaped")
    except OSError as error:
        if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise

for name in ["layout", "journal.sqlite", "key", "/run/arxcovo/installed/service/actor.sock"]:
    if (root / name).exists():
        raise RuntimeError("protected file visible")
if Path("/etc/resolv.conf").read_bytes() != b"nameserver 127.0.0.55\n":
    raise RuntimeError("resolver")
if (os.getenv("LISTEN_FDS") != "1" or os.getenv("LISTEN_PID") != str(os.getpid())
        or "LISTEN_FDS_FIRST_FD" in os.environ):
    raise RuntimeError("expected one systemd descriptor for this process")
with socket.socket(fileno=3) as listener:
    if (listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM
            or listener.getsockname() != ("127.0.0.55", 53)):
        raise RuntimeError("wrong DNS witness")
for payload in (b"expired", b"confined"):
    tmp = guest / "replacement"
    with tmp.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fchmod(handle.fileno(), 0o400)
        os.fsync(handle.fileno())
    tmp.replace(guest / "linux-test-guest.v1")
    directory = os.open(guest, os.O_DIRECTORY | os.O_RDONLY)
    os.fsync(directory)
    os.close(directory)
# Signal only after both renames and their directory fsyncs completed.
(guest / "ready").touch(exist_ok=False)
time.sleep(45)
