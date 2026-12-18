#!/usr/bin/env python3
"""Build an offline Arch 2026/10/22 trace guest as an ordinary Linux user.

    python3 -I -B scripts/build-linux-trace-guest-image.py --check-tools
    # Supply --manifest /private/pins.json --manifest-sha256 HEX for both:
    ... --verify-inputs
    ... --out-dir /private/new [--workspace-mib 256 --golden-mib 64] [--qemu-img-bin PATH]
    ... --measure-overhead --out-dir /private/new --image-manifest-sha256 HEX \
        --emulator-overhead-mib M [--probe-seconds 30 --active-seconds 300] [--dry-run] \
        [--qemu-bin PATH] [--firmware-dir DIR]

Use absolute paths under a trusted, caller-owned private directory. Obtain the
SHA-256 of pins.json independently. Strict UTF-8 JSON schema (HEX stands for a
nonzero lowercase SHA-256, angle brackets denote repeated keys):

    {"schema_version":1, "snapshot":"2026/10/22",
     "packages":{"<name>-<pkgver>-<pkgrel>-<x86_64 or any>.pkg.tar.zst":"HEX"},
     "kernel":{"vmlinux":"HEX","vmlinuz":"HEX","initramfs":"HEX"},
     "build_id":"<40 lowercase hex digits from the debug vmlinux>",
     "release":{"arxcovo-b1":"HEX","arx-lookup":"HEX","arxd":"HEX","release.sha256":"HEX"},
     "signatures":{"arch.gpg":"HEX","<each full package filename>.sig":"HEX"}}

Only release and signatures may be omitted. The sibling inputs/ directory must
contain exactly these files. The approved manifest defines the complete guest
closure (1 to 512 packages including all held versions). An optional numeric
epoch and colon precede pkgver, as in zlib-1:1.3.1-2-x86_64.pkg.tar.zst.
Review snapshot provenance,
runtime dependencies and the matching Linux 6.18 kernel trio before pinning.
Supply a dedicated trusted signer keyring for gpgv. No package scripts run.
The optional build-linux-release.py set is staged at /opt/arxcovo-release.
This builds base media. Guest provisioning, units, fs-verity enablement,
sealed inode mapping and observer pins remain separate qualification steps.

Only the timing probe needs QEMU (default /usr/bin/qemu-system-x86_64).
For raw files the builder uses /usr/bin/qemu-img when available, otherwise
Python truncate. An explicit binary path must be executable. Supply only
trusted absolute paths without links, including the optional QEMU -L directory.

Use ext4 root on /dev/vda, with a virtio-capable initramfs. The other two
files are empty rehearsal media. S6-05 mounts and golden VM contents are separate.
For timing, approve the output manifest.json separately. Supply the measured
emulator memory allowance and estimated active guest seconds excluding cold
idle. The probe boots a disposable snapshot into a dedicated systemd unit.
It conservatively includes boot and shutdown in the rate. No observer runs,
so the estimate does not establish live breakpoint cost or shipping evidence.
"""
import argparse
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

SNAPSHOT = "2026/10/22"
EPOCH = 1792627200
MIB = 1 << 20
MANIFEST_LIMIT = 512 * 1024  # Includes room for 512 detached signature pins.
KERNEL = ("vmlinux", "vmlinuz", "initramfs")
RELEASE = ("arxcovo-b1", "arx-lookup", "arxd")
HELD = {"systemd": "262.1-1", "systemd-libs": "262.1-1", "filesystem": "2025.10.12-1"}
PACKAGE = re.compile(r"([a-z0-9@_+][a-z0-9@_+.-]*)-((?:[0-9]+:)?[A-Za-z0-9._+~]+-[0-9.]+)"
                     r"-(x86_64|any)\.pkg\.tar\.zst")
GENERATOR = "usr/lib/systemd/system-environment-generators/10-arch"
GENERATOR_SHA = "ed0cb4f1db4021f8c3b5ce78fdf91d2c0624708f58f36c9cf867f4d93c3bc6da"
SYSTEMD_SLICES = {
    r"usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice":
        "68dc6e85631e077f2bc751352459823844911b93b7ba2afd95d96c893222bb50",
    r"usr/lib/systemd/system/system-systemd\x2dmute\x2dconsole.slice":
        "7a5b305d1145f1260f03f1e592f8561ca40aff6e884f1534189ef75e4ac1ba14",
    r"usr/lib/systemd/system/system-systemd\x2dveritysetup.slice":
        "1c6d548fc0c321cc8360fa294daaa15e62307a9c396a7d7de0cdfbe438591267",
}
QEMU = "qemu-system-x86_64"
TOOLS = ("bsdtar", "zstd", "fakeroot", "mkfs.ext4", "readelf")
MASKS = ("fstrim.timer", "getty.target", "getty@.service", "serial-getty@.service",
         "console-getty.service", "container-getty@.service", "autovt@.service",
         "display-manager.service")
CLOCK = b"""[Unit]
Description=Disposable trace guest timing sample
Requires=local-fs.target
After=local-fs.target
SuccessAction=poweroff-force

[Service]
Type=oneshot
TimeoutStartSec=330
ExecStart=/usr/bin/bash /usr/lib/arx-clock %i
"""
SAMPLE = b"""set -eu
[[ $1 =~ ^[0-9]{1,3}$ ]] && (( 1 <= $1 && $1 <= 300 )) || exit 1
read -r start _ </proc/uptime
/usr/bin/sleep "$1"
read -r end _ </proc/uptime
echo "ARX_CLOCK $start $end" >/dev/ttyS0
"""


class Refused(Exception):
    """Fixed diagnostics only. Never echo caller paths or guest output."""


def require(condition, message):
    if not condition:
        raise Refused(message)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid arguments, see --help")


def safe(path, *, directory=False, private=False):
    require(path.is_absolute() and ".." not in path.parts, "unsafe path")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
            "symlink or reparse point")
        if directory or part != path:
            require(stat.S_ISDIR(info.st_mode), "expected directory")
        else:
            require(stat.S_ISREG(info.st_mode), "expected regular file")
    if private and os.name == "posix":
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077,
                "private caller-owned directory required")
    return info


def digest(data):
    return hashlib.sha256(data).hexdigest()


def facts(path, expected=None, copy_to=None):
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        target = copy_to.open("xb") if copy_to else None
        try:
            for block in iter(lambda: source.read(MIB), b""):
                h.update(block)
                size += len(block)
                if target:
                    target.write(block)
        finally:
            if target:
                target.close()
    require(size and (expected is None or h.hexdigest() == expected), "empty file or SHA-256 mismatch")
    return {"sha256": h.hexdigest(), "size": size}


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def approved(path, pin):
    require(pin and safe(path).st_size <= MANIFEST_LIMIT, "missing approval or oversized manifest")
    with path.open("rb") as source:
        data = source.read(MANIFEST_LIMIT + 1)
    require(len(data) <= MANIFEST_LIMIT and digest(data) == pin, "manifest SHA-256 mismatch")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(doc, dict) and type(doc.get("schema_version")) is int
            and doc["schema_version"] == 1 and doc.get("snapshot") == SNAPSHOT,
            "unexpected schema or snapshot")
    return doc, {"sha256": pin, "size": len(data)}


def pins(doc):
    required = {"schema_version", "snapshot", "packages", "kernel", "build_id"}
    require(required <= doc.keys() <= required | {"release", "signatures"}, "unexpected pin fields")
    require(isinstance(doc["build_id"], str) and re.fullmatch("[0-9a-f]{40}", doc["build_id"])
            and int(doc["build_id"], 16), "invalid build ID")
    packages = doc["packages"]
    require(isinstance(packages, dict) and 1 <= len(packages) <= 512,
            "expected 1 to 512 guest packages")
    versions = {}
    for filename in packages:
        match = PACKAGE.fullmatch(filename)
        require(match and match[1] not in versions, "invalid or duplicate package")
        versions[match[1]] = match[2]
    require(HELD.items() <= versions.items(), "held Arch version mismatch")
    result = dict(packages)
    for field, names in (("kernel", set(KERNEL)), ("release", {*RELEASE, "release.sha256"}),
                         ("signatures", {"arch.gpg", *(p + ".sig" for p in packages)})):
        if field in doc:
            require(isinstance(doc[field], dict) and doc[field].keys() == names,
                    "incomplete or unexpected pin set")
            result.update(doc[field])
    for value in result.values():
        require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
                and int(value, 16), "invalid SHA-256")
    return result


def serial_sample(command, cwd, env, timeout):
    """Bound both time and serial output. Never relay guest console bytes."""
    deadline = time.monotonic() + timeout
    output = bytearray()
    with subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    require(left > 0 and selector.select(left), "probe timed out")
                    block = os.read(process.stdout.fileno(), 65536)
                    if not block:
                        break
                    output.extend(block)
                    require(len(output) <= MIB, "probe output limit exceeded")
            require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, "probe failed")
        finally:
            if process.poll() is None:
                process.kill()
    return bytes(output)


def run(tool, *args, cwd=None, timeout=30, executable=None):
    env = {"PATH": "/usr/bin", "LC_ALL": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": str(EPOCH),
           "E2FSPROGS_FAKE_TIME": str(EPOCH)}
    if cwd:
        env["TMPDIR"] = str(cwd)
    command = [executable or tool, *args]
    try:
        if tool == QEMU and cwd is not None:
            return serial_sample(command, cwd, env, timeout)
        return subprocess.run(command, cwd=cwd, env=env, check=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT).stdout
    except (OSError, subprocess.SubprocessError):
        raise Refused(f"{tool} failed or timed out") from None


def tool_info(tool, executable=None):
    path = executable or shutil.which(tool, path="/usr/bin")
    require(path, f"missing required host tool: {tool}")
    flag = {"mkfs.ext4": "-V", "fakeroot": "-v"}.get(tool, "--version")
    line = run(tool, flag, executable=executable).splitlines()
    require(line and 0 < len(line[0]) <= 256, f"missing version: {tool}")
    return {**facts(Path(path)), "version": line[0].decode("ascii")}


def preflight(names):
    return {tool: tool_info(tool) for tool in names}


def verify(args, work=None):
    doc, source = approved(args.manifest, args.manifest_sha256)
    expected = pins(doc)
    base = args.manifest.parent / "inputs"
    safe(base, directory=True)
    require({p.name for p in base.iterdir()} == expected.keys(), "missing or unexpected input file")
    tools = preflight((*TOOLS, "gpgv") if "signatures" in doc else TOOLS)
    inputs = {}
    for name, value in sorted(expected.items()):
        safe(base / name)
        inputs[name] = facts(base / name, value, work / name if work else None)
    # Builds only consume private copies hashed during the copy, never reopen
    # a caller's package or signature after validating the source directory.
    base = work or base
    if "signatures" in doc:
        for name in sorted(doc["packages"]):
            run("gpgv", "--keyring", base / "arch.gpg", base / (name + ".sig"), base / name)
    if "release" in doc:
        canonical = "".join(f"{expected[name]}  {name}\n" for name in RELEASE).encode()
        require(expected["release.sha256"] == digest(canonical), "inconsistent release.sha256")
    notes = run("readelf", "-nW", base / "vmlinux")
    require(re.findall(rb"Build ID: ([0-9a-f]+)", notes) == [doc["build_id"].encode()]
            and b".debug_info " in run("readelf", "-SW", base / "vmlinux"),
            "debug vmlinux or build ID mismatch")
    return doc, {"schema_version": 1, "snapshot": SNAPSHOT, "build_id": doc["build_id"],
                 "pin_manifest": source, "inputs": inputs, "tools": tools}


def guest_path(name):
    path = PurePosixPath(name)
    require(name and name == path.as_posix() and name != "." and not path.is_absolute()
            and ".." not in path.parts and "\0" not in name
            and ("\\" not in name or name in SYSTEMD_SLICES),
            "unsafe archive path")
    return path


def check_link(path, target):
    # Arch uses both absolute guest links and relative links such as ../bin.
    # Links are leaves only. Never resolve them on the build host.
    require(target and "\\" not in target and "\0" not in target, "invalid guest link")
    depth = 0 if target.startswith("/") else len(path.parts) - 1
    for part in target.split("/"):
        if part not in ("", "."):
            depth += -1 if part == ".." else 1
            require(depth >= 0, "escaping guest link")


class RootArchive:
    """Normalize a single tar before bsdtar sees any guest path."""

    def __init__(self, output):
        self.output = output
        self.entries = {}
        self.total = 0

    def add(self, info, source=None):
        path = guest_path(info.name)
        if info.isdir() and self.entries.get(path) == tarfile.DIRTYPE:
            return
        require(path not in self.entries, "duplicate guest path")
        if info.issym():
            check_link(path, info.linkname)
        elif info.islnk():
            require("\\" not in info.linkname
                    and self.entries.get(guest_path(info.linkname)) == tarfile.REGTYPE,
                    "unsafe hard link")
        else:
            require(info.isdir() or info.type in (tarfile.REGTYPE, tarfile.AREGTYPE),
                    "special archive entry")
        require(info.size >= 0 and (info.isreg() or info.size == 0), "invalid archive entry size")
        info.mtime = EPOCH
        info.pax_headers = {}
        info.uname = info.gname = ""
        self.entries[path] = info.type
        self.output.addfile(info, source)

    def package(self, filename, archive, capacity):
        metadata = None
        with tarfile.open(archive, "r:") as package:
            for info in package:
                if info.name == ".PKGINFO":
                    require(metadata is None and info.isreg() and 0 < info.size <= 65536,
                            "invalid package metadata")
                    metadata = package.extractfile(info).read().decode("utf-8")
                    continue
                if info.name in {".MTREE", ".BUILDINFO", ".INSTALL", ".CHANGELOG"}:
                    continue
                path = guest_path(info.name)
                require(not {"arxcovo", "arxcovo-cluster", "arxcovo-release", "arxd.json",
                             "cluster.json", "arxd.service", "shipping-credential-history.v1"}
                        .intersection(path.parts) and "autologin" not in info.name.lower(),
                        "guest configuration forbidden")
                if "systemd" in path.parts:
                    require(not any(re.match(r"(?:serial-getty|getty|autovt|container-getty)@.+\.service", part)
                                    for part in path.parts if not part.endswith(".wants"))
                            or (info.issym() and path.parent.name.endswith(".wants")),
                            "guest login override forbidden")
                self.total += info.size
                require(self.total <= capacity, "guest payload exceeds root capacity")
                if info.name in SYSTEMD_SLICES:
                    require(filename == "systemd-262.1-1-x86_64.pkg.tar.zst"
                            and info.isreg() and 0 <= info.size <= 1024,
                            "unexpected systemd slice")
                    data = package.extractfile(info).read()
                    require(digest(data) == SYSTEMD_SLICES[info.name], "systemd slice digest mismatch")
                    source = io.BytesIO(data)
                elif path.parent.name == "system-environment-generators" and not info.isdir():
                    require(info.name == GENERATOR and info.isreg() and info.mode & 0o111
                            and info.size <= 65536, "unexpected environment generator")
                    data = package.extractfile(info).read()
                    require(digest(data) == GENERATOR_SHA, "10-arch digest mismatch")
                    source = io.BytesIO(data)
                else:
                    source = package.extractfile(info) if info.isreg() else None
                self.add(info, source)
        match = PACKAGE.fullmatch(filename)
        for key, value in zip(("pkgname", "pkgver", "arch"), match.groups()):
            require(metadata and re.findall(rf"^{key} = (.+)$", metadata, re.M) == [value],
                    "package identity mismatch")

    def file(self, name, data):
        info = tarfile.TarInfo(name)
        info.mode = 0o644
        info.size = len(data)
        self.add(info, io.BytesIO(data))

    def finish(self, release):
        for required in (GENERATOR, "usr/lib/systemd/systemd", "usr/bin/bash", "usr/bin/sleep",
                         "usr/lib/systemd/system/fstrim.service"):
            require(self.entries.get(PurePosixPath(required)) == tarfile.REGTYPE,
                    f"missing guest component: {required}")
        self.file("etc/locale.conf", b"LANG=en_US.UTF-8\n")
        for unit in MASKS:
            mask = tarfile.TarInfo("etc/systemd/system/" + unit)
            mask.type = tarfile.SYMTYPE
            mask.linkname = "/dev/null"
            self.add(mask)
        self.file("etc/systemd/system/arx-clock@.service", CLOCK)
        self.file("usr/lib/arx-clock", SAMPLE)
        if release:
            for name in (*RELEASE, "release.sha256"):
                info = tarfile.TarInfo("opt/arxcovo-release/" + name)
                info.mode = 0o755 if name in RELEASE else 0o644
                info.size = (release / name).stat().st_size
                with (release / name).open("rb") as source:
                    self.add(info, source)
        for path in self.entries:
            for parent in path.parents:
                require(self.entries.get(parent, tarfile.DIRTYPE) == tarfile.DIRTYPE,
                        "archive path crosses a non-directory")


def assemble(doc, work, root_mib):
    root = work / "root"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    with tarfile.open(work / "root.tar", "x") as output:
        tree = RootArchive(output)
        for filename in sorted(doc["packages"]):
            # Only zstd sees the epoch-bearing filename. Both tar readers
            # receive fixed local archive names, never a host:file argument.
            run("zstd", "-dq", work / filename, "-o", "package.tar", cwd=work, timeout=180)
            tree.package(filename, work / "package.tar", root_mib * MIB)
            (work / "package.tar").unlink()
        tree.finish(work if "release" in doc else None)
    # Carry the numeric package ownership across both fakeroot sessions.
    # Neither session executes package code or mounts a filesystem.
    safe(root, directory=True)
    run("fakeroot", "-s", "owners", "--", "bsdtar", "--numeric-owner", "-xpf",
        "./root.tar", "-C", "root", cwd=work, timeout=300)
    os.utime(root, (EPOCH, EPOCH))


def build(args, work):
    safe(work, directory=True, private=True)
    doc, report = verify(args, work)
    img = args.qemu_img_bin or shutil.which("qemu-img", path="/usr/bin")
    if img:
        report["tools"]["qemu-img"] = tool_info("qemu-img", img)
    assemble(doc, work, args.root_mib)
    files = {}
    for name, mib in (("root.ext4", args.root_mib), ("workspace.ext4", args.workspace_mib),
                      ("golden.raw", args.golden_mib)):
        if img:
            run("qemu-img", "create", "-f", "raw", name, f"{mib}M", cwd=work, executable=img)
        else:
            with (work / name).open("xb") as raw:
                raw.truncate(mib * MIB)
        if name != "golden.raw":
            root = name == "root.ext4"
            fsid = str(uuid.uuid5(uuid.NAMESPACE_URL, args.manifest_sha256 + "/" + name))
            run("fakeroot", *(["-i", "owners"] if root else []), "--", "mkfs.ext4", "-F",
                "-b", "4096", "-U", fsid, "-O", "verity" if root else "quota",
                "-E", f"root_owner=0:0,hash_seed={fsid},lazy_itable_init=0,lazy_journal_init=0",
                *(["-d", "root"] if root else []), name, cwd=work, timeout=600)
        require(safe(work / name).st_size == mib * MIB, "wrong output image size")
        files[name] = facts(work / name)
    for name in KERNEL:
        files[name] = facts(work / name, doc["kernel"][name])
    report["outputs"] = files
    for name in files:
        (work / name).chmod(0o600 if name == "workspace.ext4" else 0o400)
        (work / name).rename(args.out_dir / name)
    with (work / "manifest.json").open("x", encoding="utf-8", newline="\n") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")
    (work / "manifest.json").rename(args.out_dir / "manifest.json")


def memory_guard(overhead_mib):
    require(overhead_mib and overhead_mib > 0, "measured emulator allowance required")
    with open("/proc/meminfo", "rb") as source:
        values = re.findall(rb"^MemAvailable:\s+([0-9]+) kB$", source.read(65536), re.M)
    require(len(values) == 1 and int(values[0]) >= (20 * 1024 + overhead_mib) * 1024,
            "trace memory reserve unavailable")


def measure(args):
    base = args.out_dir
    safe(base, directory=True, private=True)
    report, _ = approved(base / "manifest.json", args.image_manifest_sha256)
    for name in ("root.ext4", *KERNEL):
        safe(base / name)
        require(facts(base / name) == report["outputs"][name], "changed boot media")
    tool_info(QEMU, args.qemu_bin)
    if args.dry_run:
        return {"status": "probe inputs checked"}
    memory_guard(args.emulator_overhead_mib)
    start = time.monotonic()
    firmware = ["-L", args.firmware_dir] if args.firmware_dir else []
    output = run(QEMU, *firmware, "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "4G",
                 "-no-user-config", "-display", "none", "-nic", "none", "-monitor", "none", "-serial", "stdio",
                 "-no-reboot", "-drive", "file=root.ext4,if=virtio,format=raw,snapshot=on",
                 "-kernel", "vmlinuz", "-initrd", "initramfs", "-append",
                 "nokaslr systemd.firstboot=no root=/dev/vda rw init=/usr/lib/systemd/systemd "
                 f"console=ttyS0 quiet systemd.unit=arx-clock@{args.probe_seconds}.service",
                 cwd=base, timeout=min(args.timeout, args.budget), executable=args.qemu_bin)
    wall = time.monotonic() - start
    samples = re.findall(rb"^ARX_CLOCK ([0-9]+\.[0-9]{2}) ([0-9]+\.[0-9]{2})\r?$", output, re.M)
    require(len(samples) == 1 and 0 < wall <= min(args.budget, args.timeout),
            "invalid timing sample")
    before, after = map(float, samples[0])
    guest = after - before
    require(args.probe_seconds - 0.02 <= guest <= args.probe_seconds * 1.1,
            "unexpected guest elapsed time")
    projected = math.ceil(wall / guest * (600 + args.active_seconds))
    require(projected <= args.budget, "projected N-trace exceeds wall-clock budget")
    return {"status": "within budget", "guest_seconds": guest, "wall_seconds": wall,
            "projected_seconds": projected, "budget_seconds": args.budget}


def main(argv=None):
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                    allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    for flag in ("check-tools", "verify-inputs", "measure-overhead"):
        mode.add_argument("--" + flag, action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--image-manifest-sha256")
    parser.add_argument("--qemu-bin", type=Path)
    parser.add_argument("--qemu-img-bin", type=Path)
    parser.add_argument("--firmware-dir", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--emulator-overhead-mib", type=int)
    for flag, default, low, high in (("root-mib", 2048, 128, 32768), ("workspace-mib", 256, 32, 32768),
                                     ("golden-mib", 64, 1, 32768), ("budget", 3600, 1, 86400),
                                     ("timeout", 180, 1, 3600), ("probe-seconds", 30, 1, 300),
                                     ("active-seconds", 300, 1, 86400)):
        parser.add_argument("--" + flag, type=int, default=default, metavar=f"{low}..{high}",
                            choices=range(low, high + 1))
    try:
        require(getattr(os, "geteuid", lambda: -1)() != 0, "non-root user required")
        args = parser.parse_args(argv)
        require(sys.platform == "linux", "Linux host required")
        for binary in (args.qemu_bin, args.qemu_img_bin):
            if binary is not None:
                safe(binary)
                require(os.access(binary, os.X_OK), "QEMU binary is not executable")
        if args.firmware_dir is not None:
            safe(args.firmware_dir, directory=True)
        require(not args.dry_run or args.measure_overhead, "--dry-run requires --measure-overhead")
        if args.check_tools:
            result = preflight((*TOOLS, "gpgv"))
        elif args.measure_overhead:
            require(args.out_dir, "--out-dir required")
            result = measure(args)
        else:
            require(args.manifest and args.manifest_sha256, "approved pin manifest required")
            if args.verify_inputs:
                verify(args)
                result = {"status": "inputs checked"}
            else:
                out = args.out_dir
                require(out and out.name and ".." not in out.parts, "unsafe or missing output path")
                safe(out.parent, directory=True, private=True)
                out.mkdir(mode=0o700)
                with tempfile.TemporaryDirectory(dir=out) as work:
                    build(args, Path(work))
                result = {"status": "base image built"}
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Refused, OSError, ValueError, TypeError, KeyError, RecursionError, tarfile.TarError) as exc:
        reason = str(exc) if isinstance(exc, Refused) else "invalid input or filesystem failure"
        print(f"FAIL: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
