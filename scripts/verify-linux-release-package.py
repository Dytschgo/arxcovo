#!/usr/bin/env python3
"""Check build-linux-release.py's staged bytes without running any release image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ("arxcovo-b1", "arx-lookup", "arxd")
LOADER = "/lib64/ld-linux-x86-64.so.2"
NSS = {"getpwnam_r", "getpwuid_r", "getgrnam_r", "getgrgid_r", "getgrouplist"}
GOLDEN = "5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5"
MAX_REPORT = 32 * 1024**2


class Refusal(Exception):
    """A fixed diagnostic safe to print in Actions logs."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def check_environment(env):
    for key in env:
        require(not key.upper().startswith(("LD_", "DYLD_")) and key.upper() != "GLIBC_TUNABLES",
                "loader override refused")


def report(*command):
    # Keep tool diagnostics and paths out of the log. Reject readelf warnings
    # too, since successful exit alone need not mean a complete ELF report.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        result = subprocess.run(command, cwd=ROOT, env={**os.environ, "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, stdout=output, stderr=errors, timeout=60)
        require(result.returncode == 0 and (command[0] == "cargo" or not errors.tell()),
                "release inspection tool failed")
        require(0 < output.tell() <= MAX_REPORT, "missing or oversized inspection report")
        output.seek(0)
        return output.read(MAX_REPORT).decode("utf-8")


def check_elf(text, name):
    # Match paired_nss/role_build.py's PIE shape on both targets.
    for pattern in (r"Class:\s+ELF64", r"Machine:\s+Advanced Micro Devices X86-64",
                    r"Type:\s+DYN\b.*", r"LOAD\s+.*", r".*\(FLAGS_1\).*\bPIE\b.*"):
        require(re.search(rf"^\s*{pattern}$", text, re.MULTILINE), f"{name}: expected x86-64 PIE")
    require(not re.search(r"\((RPATH|RUNPATH|FILTER|AUXILIARY|AUDIT|DEPAUDIT)\)", text),
            f"{name}: forbidden dynamic tag")
    interp = re.findall(r"^\s*INTERP\b", text, re.MULTILINE)
    loaders = re.findall(r"\[Requesting program interpreter: (.+)\]$", text, re.MULTILINE)
    needed = re.findall(r"\(NEEDED\)[ \t]+Shared library: \[(.+)\]$", text, re.MULTILINE)
    require(len(loaders) == text.count("[Requesting program interpreter:"),
            f"{name}: malformed interpreter")
    require(len(needed) == text.count("(NEEDED)") == len(set(needed)),
            f"{name}: malformed or duplicate dependency")
    if name == "arx-lookup":
        require(len(interp) == 1 and loaders == [LOADER], "arx-lookup: wrong interpreter")
        require("libc.so.6" in needed and set(needed) <= {
            "libc.so.6", "libgcc_s.so.1", "libm.so.6", Path(LOADER).name,
        }, "arx-lookup: unexpected dependencies")
    else:
        require(not interp and not loaders and not needed, f"{name}: expected static PIE")


def check_nss(text):
    # -s prints both .dynsym and .symtab. Only undefined dynamic imports
    # establish that the five linux_nss.rs calls resolve on the host.
    dynamic = False
    imports = set()
    for line in text.splitlines():
        if line.startswith("Symbol table "):
            dynamic = line.startswith("Symbol table '.dynsym' ")
        elif dynamic:
            fields = line.split()
            if len(fields) >= 8 and fields[6] == "UND":
                imports.add(fields[7].split("@", 1)[0])
    require(NSS <= imports, "arx-lookup: missing host NSS imports")


def check_versions(text):
    # readelf -V prints both '(GLIBC_...)' and 'Name: GLIBC_...'.
    versions = re.findall(r"GLIBC_[^)\s]*", text)
    require(versions, "arx-lookup: missing glibc versions")
    for version in versions:
        match = re.fullmatch(r"GLIBC_([0-9]+)\.([0-9]+)(?:\.([0-9]+))?", version)
        require(match, "arx-lookup: unrecognized glibc version")
        require(tuple(map(int, match.groups("0"))) <= (2, 39, 0), "arx-lookup: newer than glibc 2.39")


def check_lookup(metadata, tree):
    # Metadata establishes identity and reachability, but its workspace-wide
    # features include the publisher's arxd/full even with --no-default-features.
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    require(len(packages) == len(metadata["packages"]) and len(nodes) == len(metadata["resolve"]["nodes"]),
            "duplicate Cargo graph IDs")
    lookup, = [p for p in packages.values() if p["name"] == "arx-lookup"]
    require(lookup["id"] in metadata["workspace_members"] and lookup["source"] is None
            and Path(lookup["manifest_path"]) == ROOT / "crates/arx-lookup/Cargo.toml"
            and "default" not in lookup["features"], "unexpected arx-lookup package")
    pending = [lookup["id"]]
    visited = set()
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        require(key in packages and key in nodes, "incomplete arx-lookup dependency graph")
        for dep in nodes[key]["deps"]:
            kinds = {edge["kind"] for edge in dep["dep_kinds"]}
            require(kinds and kinds <= {None, "build", "dev"}, "unknown Cargo dependency kind")
            if kinds != {"dev"}:
                pending.append(dep["pkg"])

    # Cargo 1.95 --prefix none emits one package per line, with optional
    # parenthesized annotations (source, proc-macro, or a repeated subtree).
    reachable = {}
    for key in visited:
        package = packages[key]
        reachable.setdefault((package["name"], package["version"]), []).append(key)
    selected = set()
    for index, line in enumerate(tree.splitlines()):
        row = re.fullmatch(r"([\w-]+) v(\S+)(?: \([^()\r\n]+\))*", line)
        require(row and len(reachable.get(row.groups(), ())) == 1, "unexpected arx-lookup tree entry")
        name = row[1]
        require((name == "arx-lookup") == (index == 0), "wrong arx-lookup tree root")
        require(name not in {"rusqlite", "libsqlite3-sys"}, "arx-lookup depends on SQLite")
        selected.add(name)
    require("arxd" in selected, "incomplete arx-lookup tree")


def preimage(b1, arxd):
    """Encode the two static roles from service/launch/closure.rs, including empty envp."""
    def role(token, digest, *argv):
        require(len(digest) == 32, "invalid role digest")
        args = b"".join(len(arg).to_bytes(2, "big") + arg for arg in argv)
        return bytes([token]) + digest + bytes([len(argv)]) + args + b"\0"

    flag = b"--unit-abi=d2-2"
    return (b"arxcovo/launch-closure/v3\0" + role(3, b1, b"arxcovo-b1", flag)
            + role(4, arxd, b"arxd", b"b1-actor", flag))


def regular_file(path, limit, *, allow_empty=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and (0 if allow_empty else 1) <= info.st_size <= limit,
            f"{path.name}: expected a single bounded regular file")
    return info


def verify_manifest(directory):
    manifest = directory / "release.sha256"
    require(stat.S_IMODE(regular_file(manifest, 512).st_mode) == 0o644, "release.sha256: expected 0644")
    digests = {}
    for name in IMAGES:
        path = directory / name
        regular_file(path, 128 * 1024**2)
        with path.open("rb") as stream:
            digests[name] = hashlib.file_digest(stream, "sha256").digest()
    expected = "".join(f"{digests[name].hex()}  {name}\n" for name in IMAGES)
    with manifest.open("rb") as stream:
        require(stream.read(513) == expected.encode("ascii"), "release.sha256: manifest mismatch")
    return digests


def verify(directory):
    check_environment(os.environ)
    require(directory.is_absolute() and directory.resolve(strict=True) == directory and directory.is_dir(),
            "expected a real absolute release directory")
    vector = preimage(bytes(range(32)), bytes(range(32, 64)))
    require(len(vector) == 158 and hashlib.sha256(vector).hexdigest() == GOLDEN,
            "launch closure v3 golden vector failed")
    digests = verify_manifest(directory)
    for name in IMAGES:
        check_elf(report("/usr/bin/readelf", "-W", "-h", "-l", "-d", directory / name), name)
    lookup = directory / "arx-lookup"
    check_nss(report("/usr/bin/readelf", "-W", "-s", lookup))
    target = "x86_64-unknown-linux-gnu"
    metadata = json.loads(report("cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                                 "--filter-platform", target, "--no-default-features"))
    tree = report("cargo", "tree", "--locked", "--offline", "--package", "arx-lookup", "--target", target,
                  "--edges", "normal,build", "--no-default-features", "--prefix", "none", "--format", "{p}",
                  "--color", "never")
    check_lookup(metadata, tree)
    versions = report("/usr/bin/readelf", "-W", "-V", lookup)
    check_versions(versions)
    closure = hashlib.sha256(preimage(digests["arxcovo-b1"], digests["arxd"])).hexdigest()
    with (directory / "arx-lookup-versions.txt").open("xb") as stream:
        stream.write(versions.encode("utf-8"))
    with (directory / "launch-closure.v3.txt").open("xb") as stream:
        stream.write((closure + "\n").encode("ascii"))

    # A changed binary and a matching replacement manifest must also fail.
    require(verify_manifest(directory) == digests, "release changed during verification")
    for name in IMAGES:
        print(f"{name} SHA-256 {digests[name].hex()}")
    print(f"launch closure v3 {closure}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    try:
        verify(parser.parse_args().directory)
    except Refusal as error:
        sys.exit(f"FAIL: {error}")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: could not verify release ({type(error).__name__})")
