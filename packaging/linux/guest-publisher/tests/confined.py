#!/usr/bin/python3 -IB
"""Runs as the unit's test payload only on the disposable hosted runner."""
import errno
import os
from pathlib import Path
import socket
import time

root = Path("/var/lib/arxcovo")
guest = root / "guest"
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
if socket.fromfd(0, socket.AF_INET, socket.SOCK_DGRAM).getsockname() != ("127.0.0.55", 53):
    raise RuntimeError("DNS listener")
if os.getenv("LISTEN_FDS", "0") != "0":
    raise RuntimeError("duplicate listener")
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
time.sleep(45)
