"""Private host staging for ADR 0101. No mounts, installations or VM launches.

check_assembly exercises an inert root and never returns boot inputs. The live
caller must provide a complete reviewed test-linked bundle to verified_inputs.
No environment variable, path, guest report or caller supplies the pins.
"""

from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

if sys.platform == "linux":
    import fcntl

if __package__:
    from . import account_images, base_stage, boots, kernel_stage, live_dispatch, qemu_runtime, readback
else:
    import account_images
    import base_stage
    import boots
    import kernel_stage
    import live_dispatch
    import qemu_runtime
    import readback


# W8-P2 measurement target: 3433dea11275640387998e0e5d1aebee10a1092a (post-#1084)
# crates/ tree: ede1680adb26e7b157383cb693d7de90bdf0072b
# Hosted measurement 50435392762, job 155618661560 (base 119181a77ef8e404fccfe7f18712236668588705, crates/ tree 53eca6ba78095c66962756542d41d247b080e91c). These pins authorize
# only the test-linked live bundle. Never derive them from the current build.
# The three .service pins are the reviewed RuntimeMaxSec=160s unit text.
_ROLE_PINS = {
    "etc/systemd/system/arx-candidate.service":
        (632, "ded504e0c80dac656fdc4dc4499fb665d9ba613c47f40d7bb155b971d663c38b"),
    "etc/systemd/system/arx-candidate.socket":
        (80, "bfaad3599fe72e4c6774e9ba083ee29453c17446e46632ae86c9c1f4ed178f7c"),
    "etc/systemd/system/arx-lookup.service":
        (592, "73718400f19a88493764358e7851b006589708acacfcff3f1aa5397e496b17f3"),
    "etc/systemd/system/arx-observer.service":
        (566, "376cf3ab690311811441dfe5afaed38eb9b850551ce0a947e2f4e2f073e83c6b"),
    "usr/libexec/arxcovo/candidate":
        (288021264, "5dff73114eafe5b4165fb7502d252becfe1a744af3dc2566f8399eaf16c9d9d4"),
    "usr/libexec/arxcovo/gnu":
        (292010056, "b2337928f0b9d3f125a090bbab82cf8bfa2713e9a2886e5dfcfd1bb37295c76d"),
}


def _require(condition):
    if not condition:
        raise ValueError("paired staging refused")


def _trusted(roles):
    _require(_ROLE_PINS and type(roles) is dict)
    bundle = roles.copy()
    _require(bundle.keys() == _ROLE_PINS.keys())
    base_stage._roles(bundle)  # Restrict locations and sizes before hashing.
    for name, data in bundle.items():
        _require((len(data), hashlib.sha256(data).hexdigest()) == _ROLE_PINS[name])
    return bundle


def _run(work, deadline, *argv, pass_fds=()):
    result = subprocess.run(
        argv, cwd=work, check=True, timeout=boots._left(deadline), pass_fds=pass_fds,
        env={"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    boots._left(deadline)
    return result.stdout


def _stock(work, deadline, path, *, copy=False):
    # Trust the admitted stock runner's protected /usr tree and libraries.
    # Binutils frontends can be symlinks to their architecture-specific names.
    boots._left(deadline)
    source = Path(path)
    target = source.resolve(strict=True)
    if source != target:
        link = source.lstat()
        _require(stat.S_ISLNK(link.st_mode) and link.st_uid == 0 and not copy)
    _require(target.is_relative_to("/usr") and source.parent.resolve(strict=True) == source.parent)
    for directory in set(source.parents) | set(target.parents):
        info = directory.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    info = target.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022
             and info.st_mode & 0o111 and 0 < info.st_size <= 128 * 1024**2)
    with target.open("rb") as src:
        _require(os.path.samestat(info, os.fstat(src.fileno())))
        digest = hashlib.file_digest(src, "sha256").hexdigest()
        if copy:
            dest = work / source.name
            src.seek(0)
            with account_images._private(dest) as out:
                while chunk := src.read(1024**2):
                    boots._left(deadline)
                    out.write(chunk)
            dest.chmod(0o500)
            qemu_runtime._check(dest, info.st_size, digest, deadline, 0o500)
    _require(os.path.samestat(info, source.stat()))
    boots._left(deadline)
    print(f"stock {source.name} sha256={digest}", flush=True)
    return dest if copy else source


def _admit_host(start, deadline):
    _require(type(start) is int and type(deadline) is int and 0 < start <= time.monotonic_ns()
             and start < deadline <= start + boots.BUDGET_NS
             and start == int(os.environ["ARX_HOSTED_START_NS"]))
    boots._left(deadline)
    boots._host()
    _require(not any(k.upper().startswith(("LD_", "DYLD_")) for k in os.environ))
    _require(os.environ["GITHUB_REPOSITORY"] == "Dytschgo/arxcovo")


def _admit_live(start, deadline):
    _admit_host(start, deadline)
    live_dispatch.context()
    qemu_runtime._host(Path(os.environ["RUNNER_TEMP"]))


def _admit(start, deadline):
    _admit_host(start, deadline)
    event = os.environ["GITHUB_EVENT_NAME"]
    _require((event == "push" and os.environ["GITHUB_REF"] == "refs/heads/main") or
             (event == "pull_request" and os.environ["GITHUB_BASE_REF"] == "main" and
              os.environ["GITHUB_HEAD_REF"] == "test/linux-paired-account-boots"))


@contextmanager
def _seal(data, deadline, *, disk):
    boots._left(deadline)
    _require(type(data) is bytes and 0 < len(data) <= 4 * 1024**3)
    writer = os.memfd_create("paired-input", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        remaining = memoryview(data)
        while remaining:
            boots._left(deadline)
            count = os.write(writer, remaining[:1024**2])
            _require(count > 0)
            remaining = remaining[count:]
        fcntl.fcntl(writer, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                    | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        fd = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(writer)
    try:
        blob = boots.Blob(fd, len(data), hashlib.sha256(data).digest())
        del remaining, data
        boots._verify(blob, deadline, disk=disk)
        yield blob
    finally:
        os.close(fd)


def _read_images(work, reader, deadline, blobs, entries):
    def read(blob, command):
        return _run(work, deadline, reader, "-R", command, f"/proc/self/fd/{blob.fd}",
                    pass_fds=(blob.fd,))

    readback.verify(read, *blobs[2:], entries)


@contextmanager
def _staged(start, deadline, roles):
    if roles is None:
        _admit(start, deadline)
    else:
        _admit_live(start, deadline)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as scratch, ExitStack() as stack:
        work = Path(scratch)
        qemu_runtime._host(work)
        qemu_runtime._private(work)
        print("verify stock tools and checkout", flush=True)
        git = _stock(work, deadline, "/usr/bin/git")
        head = _run(Path.cwd(), deadline, git, "rev-parse", "--verify", "HEAD")
        _require(head.strip() == os.environ["GITHUB_SHA"].encode("ascii"))
        for name in ("as", "objcopy", "timeout", "apt-get", "dpkg-deb"):
            _stock(work, deadline, "/usr/bin/" + name)
        formatter = _stock(work, deadline, "/usr/sbin/mke2fs", copy=True)
        reader = _stock(work, deadline, "/usr/sbin/debugfs", copy=True)

        print("stage pinned kernel and initramfs", flush=True)
        kernel, initrd = kernel_stage.build_boot_files(work, deadline)
        _require((len(kernel), hashlib.sha256(kernel).hexdigest()) == kernel_stage._KERNEL
                 and hashlib.sha256(initrd).hexdigest() == kernel_stage._INITRD_SHA256)
        print("stage base and account images", flush=True)
        if roles is None:
            entries = base_stage._INPUT_ONLY
            base = base_stage.build_input_base(work, formatter, deadline)
        else:
            entries = base_stage._roles(roles)
            base = base_stage.build_base(work, formatter, roles, deadline)
        pair = account_images.build_userdb_images(work, formatter, deadline)
        blobs = tuple(stack.enter_context(_seal(data, deadline, disk=i >= 2))
                      for i, data in enumerate((kernel, initrd, base, *pair)))
        del kernel, initrd, base, pair
        _require(len({blob.fd for blob in blobs}) == len({blob.sha256 for blob in blobs}) == 5)
        print("read back sealed base and both account views", flush=True)
        _read_images(work, reader, deadline, blobs, entries)

        print("stage pinned QEMU", flush=True)
        runtime = qemu_runtime.stage_runtime(work, deadline)
        # Only the existing version smoke check. Never create emulated hardware.
        version = _run(runtime, deadline, runtime / "ld-linux-x86-64.so.2",
                       "--inhibit-cache", "--library-path", runtime / "lib",
                       runtime / "qemu-system-x86_64", "--version")
        _require(version.startswith(b"QEMU emulator version 10.2.1"))
        qemu_runtime.verify_runtime(runtime, deadline)
        for i, blob in enumerate(blobs):
            boots._verify(blob, deadline, disk=i >= 2)
        boots._left(deadline)
        yield blobs, runtime
    boots._left(deadline)


def check_assembly(started_ns, deadline_ns):
    """Input-only smoke check. No launchable role bundle or Inputs escapes."""
    with _staged(started_ns, deadline_ns, None) as (blobs, _):
        for name, blob in zip(("kernel", "initrd", "inert-base", "control", "changed"), blobs):
            print(f"sealed {name} size={blob.size} sha256={blob.sha256.hex()}", flush=True)
        print(f"base lock={base_stage.LOCK_SHA256} QEMU lock={qemu_runtime.LOCK_SHA256}", flush=True)


@contextmanager
def verified_inputs(started_ns: int, deadline_ns: int, *, roles: dict[str, bytes] | None = None,
                    api_token: str = ""):
    """Yield boots.Inputs only for a complete bundle matching fixed checkout pins."""
    bundle = _trusted(roles)
    with _staged(started_ns, deadline_ns, bundle) as (blobs, runtime):
        # Recheck current main and dispatch history after the lengthy build
        # and staging, before issuing any launchable input.
        live_dispatch.confirm(deadline_ns, token=api_token)
        inputs = boots.Inputs(*blobs, runtime, qemu_runtime.verify_runtime)
        token = boots._active.set((inputs, started_ns, deadline_ns))
        try:
            yield inputs
        finally:
            boots._active.reset(token)
