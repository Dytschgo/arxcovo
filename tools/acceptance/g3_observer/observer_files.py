"""Bounded reads and exclusive publication for private observer files."""

import os
import stat
import tempfile
import time
from pathlib import Path


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def ordinary(info):
    return not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def directory(path):
    path = Path(path).absolute()
    need(".." not in path.parts, "ordinary directory required")
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        need(stat.S_ISDIR(info.st_mode) and ordinary(info), "ordinary directory required")


def regular_file(path, label):
    path = Path(path)
    directory(path.parent)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and ordinary(info), f"{label}: regular file required")
    return info


def read_bounded(path, limit, label):
    path = Path(path)
    regular_file(path, label)
    flags = sum(getattr(os, name, 0) for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"))
    with os.fdopen(os.open(path, os.O_RDONLY | flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        need(stat.S_ISREG(opened.st_mode) and ordinary(opened), f"{label}: regular file required")
        data = handle.read(limit + 1)
    need(len(data) <= limit, f"{label}: larger than {limit} bytes")
    return data


def publish_noreplace(final, data):
    final = Path(final)
    directory(final.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{final.name}.", dir=final.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, final)
    finally:
        os.unlink(tmp)


def monotonic_ms():
    # Linux CLOCK_BOOTTIME, like the PC's GetTickCount64, includes suspend.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    return time.monotonic_ns() // 1_000_000


def deadline_from_file(path, seconds):
    """Use the atomic publication's file age, then keep the deadline monotonic."""
    info = regular_file(path, "deadline file")
    age = time.time_ns() - info.st_mtime_ns
    need(0 <= age < seconds * 1_000_000_000, f"{path.name}: expired or invalid file time")
    return monotonic_ms() + seconds * 1000 - (age + 999_999) // 1_000_000


def require_time(deadline):
    need(monotonic_ms() < deadline, "observer deadline expired")
