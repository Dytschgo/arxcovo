"""Passive inventory only. No claim about authority, custody or runtime support."""

import os
import re
import stat
import sys
from contextlib import contextmanager


RELEASE = ("usr", "lib", "os-release")
NSS = ("usr", "lib", "x86_64-linux-gnu", "libnss_systemd.so.2")
TOOL = ("usr", "bin", "bwrap")
LIMIT = 8192


@contextmanager
def parent(parts):
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in parts[:-1]:
            old, fd = fd, os.open(name, flags, dir_fd=fd)
            os.close(old)
        yield fd
    finally:
        os.close(fd)


def ubuntu():
    with parent(RELEASE) as directory:
        name = RELEASE[-1]
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            return None
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            if not os.path.samestat(info, os.fstat(fd)):
                return None
            data = os.read(fd, LIMIT + 1)
        finally:
            os.close(fd)
    if len(data) != info.st_size or b"\0" in data:
        return None

    # Accept only the stock simple forms for these two keys. Never source the file.
    fields = {}
    for line in data.split(b"\n"):
        key, sep, value = line.partition(b"=")
        if key.strip() in (b"ID", b"VERSION_ID"):
            if not sep or key != key.strip() or key in fields:
                return None
            match = re.fullmatch(rb"""(["']?)([a-z0-9._-]+)\1""", value)
            if not match:
                return None
            fields[key] = match[2]
    if len(fields) != 2:
        return None
    return fields == {b"ID": b"ubuntu", b"VERSION_ID": b"24.04"}


def platform_ok():
    if sys.platform != "linux" or sys.maxsize != 2**63 - 1:
        return False
    machine = os.uname().machine
    if not machine:
        return None
    if machine != "x86_64":
        return False
    libc = os.confstr("CS_GNU_LIBC_VERSION")
    if not libc or not re.fullmatch(r"glibc [0-9]+\.[0-9]+", libc):
        return None
    return ubuntu()


def ordinary_ids():
    for ids in (os.getresuid(), os.getresgid()):
        if len(ids) != 3:
            return None
        if not 0 < ids[0] < 2**32 - 1 or ids != (ids[0],) * 3:
            return False
    return True


def installed(parts, required):
    with parent(parts) as directory:
        info = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
    mode = info.st_mode
    return (stat.S_ISREG(mode) and info.st_size > 0 and info.st_uid == 0
            and not mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and mode & required == required)


def observe(check, *args):
    try:
        value = check(*args)
    except FileNotFoundError:
        return "missing"
    except (OSError, AttributeError, NotImplementedError, ValueError, TypeError):
        return "unknown"
    if value is True:
        return "ok"
    return "ineligible" if value is False else "unknown"


def main():
    ready = True
    for key, check, args in (
        ("platform", platform_ok, ()),
        ("process_ids", ordinary_ids, ()),
        ("nss", installed, (NSS, 0o004)),
        ("bwrap", installed, (TOOL, 0o005)),
    ):
        result = observe(check, *args)
        print(f"{key}_{result}=true")
        if result != "ok":
            ready = False
            if key in ("platform", "process_ids"):
                break
    print("ready_for_review=" + ("true" if ready else "false"))
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
