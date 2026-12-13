"""Fixed ADR 0101 proof-2 guest accounts. No host account database inputs.

Merge base_overlay() into the reviewed root tar exactly once. Reserve its
paths and exclude package userdb entries, NSS caches and competing providers.
Mount ONE returned userdb filesystem at /etc/userdb before PID 1. The caller
must verify the tool and its dependencies, keep exclusive custody of the job,
seal the returned bytes, attach and mount read-only, and qualify both views.
"""

import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import NamedTuple


class _User(NamedTuple):
    name: str
    uid: int
    gid: int
    home: str = "/nonexistent"
    shell: str = "/usr/sbin/nologin"


# guest_provider.rs checks the whole local file, including the final member.
_FIXTURE = _User("fixture", 1061, 1072, shell="/bin/sh")
_ALTERNATE = 1073
# ADR 0101 option 1: the lookup service runs as a dedicated static, locked
# non-login identity. dbus-daemon resolves it from these fixed records. Never
# install per-unit versions of any of these databases.
_SYSTEM = (
    _User("daemon", 1, 1),
    _User("messagebus", 100, 100),
    _User("systemd-network", 101, 101),
    _User("systemd-resolve", 102, 102),
    _User("systemd-timesync", 103, 103),
    _User("arx-candidate", 980, 980),
    _User("arx-observer", 981, 981),
    _User("arx-lookup", 982, 982),
)
# nss-systemd synthesizes root and nobody. Mirror every other fixed login
# in public drop-ins, so a failed passwd lookup can never fall through to files.
_LOCAL = (
    _User("root", 0, 0, "/root", "/bin/sh"),
    _User("nobody", 65534, 65534),
    *_SYSTEM, _FIXTURE,
)
_GROUPS = (
    ("root", 0, ""), ("nogroup", 65534, ""),
    ("adm", 4, ""), ("tty", 5, ""), ("disk", 6, ""), ("utmp", 43, ""),
    ("systemd-journal", 999, ""),
    *((u.name, u.gid, "") for u in _SYSTEM),
    ("base", _FIXTURE.gid, ""), ("alternate", _ALTERNATE, ""),
    ("sudo", 27, ""), ("extra", 1074, _FIXTURE.name),
)
PASSWD = "".join(
    f"{u.name}:x:{u.uid}:{u.gid}::{u.home}:{u.shell}\n" for u in _LOCAL
).encode("ascii")
GROUP = "".join(f"{name}:x:{gid}:{members}\n" for name, gid, members in _GROUPS).encode("ascii")
NSSWITCH = (b"passwd: systemd\ngroup: files\ninitgroups: files\n"
            b"shadow: files\ngshadow: files\nhosts: files\n")


def _archive(entries: dict[str, bytes | None]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path, content in sorted(entries.items()):
            entry = tarfile.TarInfo(path)
            entry.uid = entry.gid = entry.mtime = 0
            entry.uname = entry.gname = ""
            if content is None:
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
            else:
                entry.mode = 0o400 if path in ("etc/shadow", "etc/gshadow") else 0o444
                entry.size = len(content)
                archive.addfile(entry, io.BytesIO(content))
    return out.getvalue()


def base_overlay() -> bytes:
    """Numeric-owner USTAR for a 0:0, 0755 root. Keep /etc/userdb empty."""
    return _archive({
        "etc": None,
        "etc/userdb": None,
        "etc/passwd": PASSWD,
        "etc/group": GROUP,
        "etc/nsswitch.conf": NSSWITCH,
        "etc/shadow": "".join(f"{u.name}:!:::::::\n" for u in _LOCAL).encode("ascii"),
        "etc/gshadow": "".join(f"{n}:!::{m}\n" for n, _, m in _GROUPS).encode("ascii"),
    })


def _userdb_tar(*, changed: bool) -> bytes:
    entries = {}
    for user in (*_SYSTEM, _FIXTURE):
        record = {
            "userName": user.name,
            "uid": user.uid,
            "gid": _ALTERNATE if changed and user == _FIXTURE else user.gid,
            "homeDirectory": user.home,
            "shell": user.shell,
            "locked": True,
        }
        data = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        entries[f"{user.name}.user"] = entries[f"{user.uid}.user"] = data
    return _archive(entries)


class UserdbImages(NamedTuple):
    control: bytes
    changed: bytes


_IMAGE_SIZE = 8 * 1024 * 1024
_UUID = "141d783b-5a6e-4cf4-b546-a22677e91d01"
_EPOCH = "1700000000"


def _remaining(deadline_ns: int) -> float:
    left = deadline_ns - time.monotonic_ns()
    if not 0 < left <= 780_000_000_000:
        raise TimeoutError("account image budget")
    return left / 1_000_000_000


def _caller_uid() -> int:
    if (sys.platform != "linux" or os.getuid() != os.geteuid() or os.getuid() == 0
            or os.getgid() != os.getegid() or os.getgid() == 0):
        raise ValueError("ordinary Linux runner required")
    return os.getuid()


def _check_job(job: Path, tool: Path, uid: int) -> None:
    if (not job.is_absolute() or ".." in tool.parts or job == tool
            or not tool.is_relative_to(job)
            or tool.name != "mke2fs"):
        raise ValueError("expected job-local mke2fs")
    for directory in reversed(tool.parents):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("unsafe staging path")
        if directory.is_relative_to(job) and (info.st_uid != uid or info.st_mode & 0o022):
            raise ValueError("unsafe job directory")
    info = tool.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or info.st_mode & 0o6022 or not info.st_mode & stat.S_IXUSR):
        raise ValueError("unsafe mke2fs")


def _private(path: Path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600), "w+b")


def _build_one(work: Path, tool: Path, source: bytes, deadline_ns: int) -> bytes:
    _remaining(deadline_ns)
    tar = work / "input.tar"
    image = work / "userdb.ext4"
    config = work / "mke2fs.conf"
    with _private(tar) as stream:
        stream.write(source)
    with _private(config) as stream:
        stream.write(b"[defaults]\n\tbase_features = sparse_super,large_file,filetype\n"
                     b"[fs_types]\n\text4 = {\n\t\tfeatures = extent\n\t}\n")
    env = {
        "LC_ALL": "C", "HOME": str(work), "TMPDIR": str(work),
        "MKE2FS_CONFIG": str(config), "E2FSPROGS_FAKE_TIME": _EPOCH, "SOURCE_DATE_EPOCH": _EPOCH,
    }
    # Precreate an ordinary private file. Hold that inode through the tool
    # invocation and copy only a complete bounded image into immutable bytes.
    with _private(image) as stream:
        stream.truncate(_IMAGE_SIZE)
        subprocess.run(
            [str(tool), "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256",
             "-m", "0", "-N", "128", "-U", _UUID, "-O", "extent,filetype,^has_journal",
             "-E", f"root_owner=0:0,root_perms=0755,hash_seed={_UUID},lazy_itable_init=0",
             "-d", str(tar), str(image)],
            cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, timeout=_remaining(deadline_ns),
        )
        _remaining(deadline_ns)
        info = os.fstat(stream.fileno())
        if (not os.path.samestat(info, image.lstat()) or info.st_nlink != 1
                or info.st_size != _IMAGE_SIZE or info.st_mode & 0o077):
            raise ValueError("unexpected image file")
        stream.seek(0)
        data = stream.read(_IMAGE_SIZE + 1)
    # Sanity check the ext superblock. Mounted content and custody still
    # require separate verification by the guest.
    if (len(data) != _IMAGE_SIZE or data[1024 + 56:1024 + 58] != b"\x53\xef"
            or not struct.unpack_from("<I", data, 1024 + 96)[0] & 0x40):
        raise ValueError("expected ext4 with extents")
    return data


def build_userdb_images(job: Path, mke2fs: Path, deadline_ns: int) -> UserdbImages:
    """Build both images with a verified job-local tool and one monotonic cutoff."""
    _remaining(deadline_ns)
    _check_job(job, mke2fs, _caller_uid())

    def build(changed: bool) -> bytes:
        with tempfile.TemporaryDirectory(prefix="account-", dir=job) as work:
            return _build_one(Path(work), mke2fs, _userdb_tar(changed=changed), deadline_ns)

    pair = UserdbImages(build(False), build(True))
    if pair.control == pair.changed:
        raise ValueError("indistinguishable account images")
    _remaining(deadline_ns)
    return pair
