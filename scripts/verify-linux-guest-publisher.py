#!/usr/bin/env python3
"""Verify the S6-08 bundle against build.sh's private outputs, without executing it."""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zlib

spec = importlib.util.spec_from_file_location(
    "release", Path(__file__).with_name("verify-linux-release-package.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
require = release.require

SOURCE = release.ROOT / "packaging/linux/guest-publisher"
BINARY = "arxcovo-guest-publisher"
UNITS = (BINARY + ".service", BINARY + ".socket", "guest-resolv.conf")
# build.sh hashes the two glob expansions in C order, then the resolver.
FILES = (BINARY, *UNITS[:2], "probe.initramfs", "probe.kernel", UNITS[2])
MANIFEST = "publisher.sha256"
LIMIT = 128 << 20


def digest(path, limit=LIMIT, *, allow_empty=False):
    release.regular_file(path, limit, allow_empty=allow_empty)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def permissions(path):
    return stat.S_IMODE(path.lstat().st_mode)


def check_manifest(directory):
    require({p.name for p in directory.iterdir()} == {*FILES, MANIFEST}, "unexpected bundle contents")
    hashes = {}
    for name in FILES:
        path = directory / name
        hashes[name] = digest(path, 65536 if name in UNITS else LIMIT)
        require(permissions(path) == (0o755 if name == BINARY else 0o444),
                f"{name}: wrong mode")
    expected = "".join(f"{hashes[name]}  {name}\n" for name in FILES)
    manifest = directory / MANIFEST
    release.regular_file(manifest, 1024)
    require(manifest.read_bytes() == expected.encode("ascii"), "publisher.sha256 mismatch")
    return hashes


def check_kernel(directory, expected):
    build = directory.parent / "kernel"
    require(digest(build / "arch/x86/boot/bzImage") == expected, "kernel differs from build")
    config = build / ".config"
    release.regular_file(config, 4 << 20)
    required = set((SOURCE / "probe/kernel.config").read_text("ascii").splitlines())
    required.add("CONFIG_X86_64=y")
    require(required <= set(config.read_text("utf-8").splitlines()), "missing probe kernel settings")
    with (directory / "probe.kernel").open("rb") as stream:
        header = stream.read(0x238)
    require(len(header) == 0x238 and header[0x1fe:0x200] == b"\x55\xaa"
            and header[0x202:0x206] == b"HdrS" and header[0x236] & 1,
            "expected x86-64 Linux boot image")


def contents(sysroot):
    """Exact expected newc inventory, including every staged library."""
    expected = {name: None for name in (".", "dev", "proc", "sys")}
    for path in sysroot.rglob("*"):
        name = path.relative_to(sysroot).as_posix()
        mode = path.lstat().st_mode
        require(name not in expected and name not in ("init", "probe.py")
                and len(expected) < 4096, "invalid sysroot")
        # Python packages can legitimately have a zero-byte __init__.py.
        expected[name] = None if stat.S_ISDIR(mode) else (permissions(path), digest(path, allow_empty=True))
    for name in ("bin/busybox", "bin/ip", "usr/bin/python3"):
        require(expected.get(name) and expected[name][0] == 0o755, "missing probe tool")
    expected["init"] = (0o755, digest(SOURCE / "probe/init"))
    expected["probe.py"] = (0o444, digest(SOURCE / "probe/probe.py"))
    return expected


def check_initramfs(path, sysroot):
    # Do not extract archive paths. Bound inflation and reject concatenated
    # gzip streams, links, devices, duplicate names and extra payloads.
    expected = contents(sysroot)
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = decoder.decompress(path.read_bytes(), LIMIT)
    require(decoder.eof and not decoder.unused_data, "invalid or oversized gzip")
    pos = 0
    while True:
        header = raw[pos:pos+110]
        require(re.fullmatch(rb"070701[0-9a-fA-F]{104}", header), "invalid newc header")
        fields = [int(header[i:i+8], 16) for i in range(6, 110, 8)]
        _, mode, uid, gid, links, _, size, _, _, _, _, length, checksum = fields
        pos += 110
        require(1 < length <= 512 and raw[pos+length-1:pos+length] == b"\0"
                and not (uid or gid or checksum), "invalid newc metadata")
        name = raw[pos:pos+length-1].decode("ascii").removeprefix("./")
        pos = (pos + length + 3) & ~3
        end = pos + size
        require(end <= len(raw), "truncated newc member")
        if name == "TRAILER!!!":
            require(not expected and not size and not any(raw[pos:]), "incomplete or trailing archive")
            return
        require(name in expected, "unexpected newc member")
        entry = expected.pop(name)
        if entry is None:
            require(stat.S_ISDIR(mode) and not size and not mode & 0o7022, "invalid newc directory")
        else:
            require(stat.S_ISREG(mode) and links == 1 and
                    (stat.S_IMODE(mode), hashlib.sha256(raw[pos:end]).hexdigest()) == entry,
                    "wrong newc file")
        pos = (end + 3) & ~3


def verify(directory, sysroot):
    release.check_environment(os.environ)
    for root in (directory, sysroot):
        require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
                "real absolute directory required")
    hashes = check_manifest(directory)
    for name in UNITS:
        require(hashes[name] == digest(SOURCE / name, 65536), "unit or resolver mismatch")
    musl = directory.parent / "target/x86_64-unknown-linux-musl/release" / BINARY
    # Cargo may hard-link its output from deps/. Only the installed copy
    # in the upload directory must have a single link.
    info = musl.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMIT, "invalid musl output")
    with musl.open("rb") as stream:
        require(hashes[BINARY] == hashlib.file_digest(stream, "sha256").hexdigest(),
                "publisher differs from musl build")
    release.check_elf(release.report("/usr/bin/readelf", "-W", "-h", "-l", "-d",
                                     directory / BINARY), BINARY)
    check_kernel(directory, hashes["probe.kernel"])
    check_initramfs(directory / "probe.initramfs", sysroot)
    require(check_manifest(directory) == hashes, "bundle changed during verification")
    for name, value in hashes.items():
        print(f"{name} SHA-256 {value}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("sysroot", type=Path)
    args = parser.parse_args()
    try:
        verify(args.directory, args.sysroot)
    except release.Refusal as error:
        sys.exit(f"FAIL: {error}")
    except (OSError, ValueError, zlib.error, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: publisher inspection failed ({type(error).__name__})")
