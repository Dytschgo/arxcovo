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
masked = ("/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue")
readonly = ("/", "/dev", "/run", "/etc", "/var", "/var/lib", root,
            "/etc/arxcovo", "/run/arxcovo", "/run/arxcovo/installed",
            "/run/arxcovo/installed/guest-export", "/usr/lib/arxcovo/test-assets",
            "/srv", "/srv/test/guest-observe", "/srv/outer/guest-observe")
for parent in (*masked, *readonly):
    path = Path(parent) / "arxcovo-denied"
    try:
        with path.open("xb"):
            raise RuntimeError(f"write escaped: {path}")
    except OSError as error:
        if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise

# A DAC refusal alone does not establish a read-only mount. Check the
# namespace seen by this process, including the procfs and sysfs views.
for parent in (*readonly, "/proc", "/sys", "/sys/fs/cgroup"):
    if not os.statvfs(parent).f_flag & os.ST_RDONLY:
        raise RuntimeError(f"writable mount: {parent}")
if os.statvfs(guest).f_flag & os.ST_RDONLY:
    raise RuntimeError(f"publication mount is read-only: {guest}")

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
