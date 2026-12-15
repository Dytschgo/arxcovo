"""Build one ADR 0101 Ubuntu Resolute amd64 root. No mounts or installs.

The trusted job admits the fixed head and ordinary runner, verifies mke2fs
and its closure, and exclusively owns job through cleanup. Supply reviewed
role binaries (static or using the pinned guest libraries) and unit bytes,
never user input. Use direct children of usr/libexec/arxcovo/ and
etc/systemd/system/ (arx-*.service or arxcovo-*.service, likewise .socket).
default.target starts all supplied units. Each service gets an immutable
dependency on the stock system bus and userdb manager. The caller owns role
ordering, credentials, launch measurements including drop-ins, the READY
handshake after PID 1 owns its bus name, and poweroff after ACK.

Seal this result once for both boots. Before exec of /usr/lib/systemd/systemd
the initrd mounts / and /etc/userdb ext4 ro,noload, provides /dev, /proc,
/sys and volatile /run (root:root 0755), /tmp and /var. No writable
overlay on the root or the account view. Check actual mounted custody,
provider activity and bus FD transfer independently in the guest.
"""

import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid

if __package__:
    from . import account_images, qemu_runtime as runtime
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import account_images
    import qemu_runtime as runtime
    sys.path.pop(0)


# Resolute release main + universe binary-amd64. Each package=version,
# size, SHA256 precedes its regular member, guest path, size, SHA256 rows.
# Install the loader at PT_INTERP and libraries at their SONAMEs, including
# systemd's private RUNPATH. Include late loads for NSS, unwinding, mount,
# ACL, seccomp and BPF. No package trees, account files, presets or hooks.
LOCK_SHA256 = "4be302ebf7a783f4f92f2b51a99f78ff30daf9c3a8de83921079da776e3c8cea"
# The debug=0 GNU libtest measured 257,857,280 bytes on Sentinel; post-D2-2
# candidate linked at 268,766,696 bytes (run 49524313583, job 152471774795).
# Bound both test images independently and reserve space for the pinned OS.
MAX_ROLE = 320 * 1024**2
MAX_PAIR = 2 * MAX_ROLE
_IMAGE_SIZE = MAX_PAIR + 64 * 1024**2
_INERT_SIZE = 128 * 1024**2
_UUID = "2078511e-344c-4b38-98fb-10adf46bd8b4"
_UNITS = "etc/systemd/system/"
_BIN = "usr/libexec/arxcovo/"
_BUS = "dbus.service systemd-userdbd.service"


def _require(ok):
    if not ok:
        raise ValueError("paired base refused")


def _pins():
    with Path(__file__).with_suffix(".lock").open("rb") as stream:
        data = stream.read(16385)
    _require(hashlib.sha256(data).hexdigest() == LOCK_SHA256)
    packages = {}
    seen = set()
    for line in data.decode("ascii").splitlines():
        if line.startswith("  "):
            member, name, size, sha = line.split()
            _require(name not in seen)
            seen.add(name)
            files[name] = (member, int(size), sha)
        else:
            spec, size, sha = line.split()
            _require(spec not in packages)
            files = {}
            packages[spec] = (int(size), sha, files)
    return packages


PACKAGES = _pins()


def _download(work, deadline):
    # APT_CONFIG is read before host hooks. Never resolve against installed
    # packages, inherit sources, or run maintainer scripts.
    for directory in ("etc/apt.conf.d", "etc/sources.list.d", "etc/preferences.d",
                      "state/lists/partial", "cache/archives/partial", "log"):
        (work / directory).mkdir(parents=True)
    (work / "status").touch()
    (work / "config").write_text(
        f'Dir::Etc "{work}/etc";\nDir::State "{work}/state";\n'
        f'Dir::State::status "{work}/status";\nDir::Cache "{work}/cache";\n'
        f'Dir::Log "{work}/log";\nAPT::Architecture "amd64";\nAcquire::Languages "none";\n',
        encoding="ascii",
    )
    (work / "etc/sources.list").write_text(
        "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
        "https://archive.ubuntu.com/ubuntu resolute main universe\n", encoding="ascii",
    )
    runtime._run(work, deadline, "/usr/bin/apt-get", "update", "--error-on=any")
    runtime._run(work, deadline, "/usr/bin/apt-get", "download", *PACKAGES)


def _packages(work, deadline):
    _download(work, deadline)
    result = {}
    for spec, (size, sha, files) in PACKAGES.items():
        deb, = work.glob(spec.split("=")[0] + "_*.deb")
        runtime._check(deb, size, sha, deadline)
        with tempfile.TemporaryFile(dir=work) as payload:
            runtime._run(work, deadline, "/usr/bin/dpkg-deb", "--fsys-tarfile", deb, output=payload)
            payload.seek(0)
            with tarfile.open(fileobj=payload, mode="r:") as archive:
                for name, (source, length, pin) in files.items():
                    runtime._left(deadline)
                    member = archive.getmember("./" + source)
                    _require(member.isreg() and member.size == length)
                    with archive.extractfile(member) as f:
                        data = f.read(length + 1)
                    _require(len(data) == length and hashlib.sha256(data).hexdigest() == pin)
                    result[name] = data
    return result


def _role_size(total, length):
    _require(0 < length <= MAX_ROLE and total + length <= MAX_PAIR)
    return total + length


def _roles(roles):
    _require(type(roles) is dict and 0 < len(roles) <= 64)
    entries = {}
    units = []
    total = 0
    for name, data in roles.items():
        _require(type(name) is str and type(data) is bytes and data)
        if re.fullmatch(_BIN + r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name):
            total = _role_size(total, len(data))
        else:
            _require(re.fullmatch(_UNITS + r"arx(?:covo)?-[a-zA-Z0-9_-]{1,48}\.(service|socket)", name)
                     and len(data) <= 65536 and b"\0" not in data)
            units.append(name.removeprefix(_UNITS))
            if name.endswith(".service"):
                entries[name + ".d/10-paired.conf"] = (
                    f"[Unit]\nRequires={_BUS}\nAfter={_BUS}\n".encode("ascii")
                )
        entries[name] = data
    _require(total and any(unit.endswith(".service") for unit in units))
    entries[_UNITS + "default.target"] = (
        "[Unit]\nDescription=Paired account proof\nRequires=" + " ".join(sorted(units)) + "\n"
    ).encode("ascii")
    return entries


def _mode(name):
    if name.startswith((_BIN, "usr/bin/", "usr/lib/systemd/systemd", "lib64/")) or name == "bin/sh":
        return 0o555
    return 0o444


_DIRECTORIES = {"dev", "proc", "sys", "run", "tmp", "var/tmp", "root", "home", "work", "work/arxcovo",
                "etc/dbus-1/system.d", "usr/share/dbus-1/system-services", "var/lib/dbus"}
_CONFIG = {
    "etc/machine-id": b"197c7f54102147c1af4ba4e4f53c9d76\n",
    "etc/systemd/system.conf": b"[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=null\n",
}

# No executable, unit dependency or role in the input-only root.
_INPUT_ONLY = {
    _UNITS + "default.target": (
        b"[Unit]\nDescription=Input assembly only\nDefaultDependencies=no\nRefuseManualStart=yes\n"
    ),
}


def _root_tar(stream, packages, roles, deadline):
    # Append after the last overlay entry, preserving its numeric headers,
    # contents and modes verbatim. Nothing else supplies account data.
    stream.write(account_images.base_overlay())
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="a:", format=tarfile.USTAR_FORMAT) as archive:
        reserved = {member.name for member in archive}
        directories = set(_DIRECTORIES)
        entries = _CONFIG.copy()
        for group in (packages, roles):
            _require(entries.keys().isdisjoint(group))
            entries.update(group)
        for name in (*directories, *entries):
            path = PurePosixPath(name)
            _require(not path.is_absolute() and ".." not in path.parts and str(path) == name)
            directories.update(str(p) for p in path.parents if p != PurePosixPath("."))
        directories.discard("etc")  # Already present in base_overlay().
        _require(reserved.isdisjoint(entries) and reserved.isdisjoint(directories)
                 and directories.isdisjoint(entries))
        for name in sorted(directories | entries.keys()):
            runtime._left(deadline)
            member = tarfile.TarInfo(name)
            member.uid = member.gid = member.mtime = 0
            if name in directories:
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                archive.addfile(member)
            else:
                member.mode = _mode(name)
                member.size = len(entries[name])
                archive.addfile(member, io.BytesIO(entries[name]))


def _format(work, tool, source, deadline, image_size):
    config = work / "mke2fs.conf"
    with account_images._private(config) as f:
        f.write(b"[defaults]\n\tbase_features = sparse_super,large_file,filetype\n"
                b"[fs_types]\n\text4 = {\n\t\tfeatures = extent\n\t}\n")
    env = {
        "LC_ALL": "C", "HOME": str(work), "TMPDIR": str(work), "MKE2FS_CONFIG": str(config),
        "E2FSPROGS_FAKE_TIME": "1700000000", "SOURCE_DATE_EPOCH": "1700000000",
    }
    image = work / "base.ext4"
    with account_images._private(image) as f:
        f.truncate(image_size)
        subprocess.run(
            [str(tool), "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256",
             "-m", "0", "-N", "1024", "-U", _UUID, "-O", "extent,filetype,^has_journal",
             "-E", f"root_owner=0:0,root_perms=0755,hash_seed={_UUID},lazy_itable_init=0",
             "-d", str(source), str(image)],
            cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, timeout=runtime._left(deadline),
        )
        runtime._left(deadline)
        info = os.fstat(f.fileno())
        _require(os.path.samestat(info, image.lstat()) and info.st_nlink == 1
                 and info.st_size == image_size and not info.st_mode & 0o077)
        f.seek(0)
        data = f.read(image_size + 1)
    sb = data[1024:2048]
    _require(len(data) == image_size and sb[56:60] == b"\x53\xef\x01\x00"
             and sb[104:120] == uuid.UUID(_UUID).bytes
             and struct.unpack_from("<I", sb, 4)[0] == image_size // 4096
             and struct.unpack_from("<I", sb, 24)[0] == 2
             and not sb[92] & 4 and sb[96] & 0x40 and not sb[96] & 4)
    return data


def build_base(job: Path, mke2fs: Path, roles: dict[str, bytes], deadline_ns: int) -> bytes:
    """Return one immutable ext4 byte string under the original 780 s cutoff."""
    return _build(job, mke2fs, _roles(roles), deadline_ns)


def build_input_base(job: Path, mke2fs: Path, deadline_ns: int) -> bytes:
    """Exercise the same packaging with an inert default target and no roles."""
    return _build(job, mke2fs, _INPUT_ONLY, deadline_ns)


def _build(job, mke2fs, entries, deadline_ns):
    runtime._left(deadline_ns)
    runtime._host(job)
    runtime._private(job)
    account_images._check_job(job, mke2fs, account_images._caller_uid())
    with tempfile.TemporaryDirectory(prefix="base-", dir=job) as directory:
        work = Path(directory)
        packages = _packages(work, deadline_ns)
        source = work / "root.tar"
        with account_images._private(source) as stream:
            _root_tar(stream, packages, entries, deadline_ns)
        size = _INERT_SIZE if entries is _INPUT_ONLY else _IMAGE_SIZE
        result = _format(work, mke2fs, source, deadline_ns, size)
    runtime._left(deadline_ns)
    return result
