"""Non-root, disposable input check. Never start a guest or mount a disk."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import account_images
import boots
import qemu_runtime
sys.path.pop(0)


def require(condition):
    if not condition:
        raise ValueError("input check refused")


def run(work, deadline, *argv):
    result = subprocess.run(
        argv, cwd=work, check=True, timeout=boots._left(deadline),
        env={"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    boots._left(deadline)
    return result.stdout


def stock_tool(work, name):
    # This smoke test uses the stock runner's e2fsprogs, never an install or
    # a PATH lookup. Release qualification separately pins the build closure.
    source = Path("/usr/sbin") / name
    info = source.lstat()
    require(source.resolve(strict=True) == source and stat.S_ISREG(info.st_mode)
            and info.st_uid == 0 and not info.st_mode & 0o6022)
    target = work / name
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    target.chmod(0o500)
    with source.open("rb") as src, target.open("rb") as dst:
        digest = hashlib.file_digest(dst, "sha256").hexdigest()
        require(digest == hashlib.file_digest(src, "sha256").hexdigest())
    print(f"stock {name} sha256={digest}", flush=True)
    return target


def verify_image(work, debugfs, data, changed, deadline):
    # Read the real ext4 contents, including both the UID and name indexes.
    # An ext magic number or two unequal filesystem hashes alone proves little.
    disk = work / ("changed.ext4" if changed else "control.ext4")
    with disk.open("xb") as out:
        out.write(data)
    disk.chmod(0o400)
    expected = account_images._userdb_tar(changed=changed)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(expected), mode="r:") as archive:
        for member in archive:
            require(member.isreg() and member.size > 0)
            actual = run(work, deadline, debugfs, "-R", f"cat /{member.name}", disk)
            require(actual == archive.extractfile(member).read())
            count += 1
    require(count == 16)
    print(f"PASS {disk.stem} records={count} sha256={hashlib.sha256(data).hexdigest()}", flush=True)


def main():
    phase = "admission"
    try:
        start = int(os.environ["ARX_HOSTED_START_NS"])
        deadline = start + boots.BUDGET_NS
        require(0 < start <= time.monotonic_ns())
        boots._left(deadline)
        boots._host()
        require(not any(k.upper().startswith(("LD_", "DYLD_")) for k in os.environ))
        require(os.environ["GITHUB_REPOSITORY"] == "Dytschgo/arxcovo")
        event = os.environ["GITHUB_EVENT_NAME"]
        require((event == "push" and os.environ["GITHUB_REF"] == "refs/heads/main") or
                (event == "pull_request" and os.environ["GITHUB_BASE_REF"] == "main" and
                 os.environ["GITHUB_HEAD_REF"] == "test/linux-paired-account-boots"))
        with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as scratch:
            work = Path(scratch)
            qemu_runtime._host(work)
            qemu_runtime._private(work)
            head = run(Path.cwd(), deadline, "/usr/bin/git", "rev-parse", "--verify", "HEAD")
            require(head.strip() == os.environ["GITHUB_SHA"].encode("ascii"))
            phase = "stock e2fsprogs"
            formatter = stock_tool(work, "mke2fs")
            reader = stock_tool(work, "debugfs")
            phase = "format userdb images"
            images = account_images.build_userdb_images(work, formatter, deadline)
            for changed, image in enumerate(images):
                phase = "changed readback" if changed else "control readback"
                verify_image(work, reader, image, bool(changed), deadline)
            phase = "stage pinned QEMU"
            runtime = qemu_runtime.stage_runtime(work, deadline)
            phase = "load pinned QEMU"
            # The version path does not create any emulated hardware.
            version = run(runtime, deadline, runtime / "ld-linux-x86-64.so.2",
                          "--inhibit-cache", "--library-path", runtime / "lib",
                          runtime / "qemu-system-x86_64", "--version")
            require(version.startswith(b"QEMU emulator version 10.2.1"))
            qemu_runtime.verify_runtime(runtime, deadline)
            print(f"PASS QEMU 10.2.1 lock={qemu_runtime.LOCK_SHA256}", flush=True)
            phase = "cleanup"
        boots._left(deadline)
    except Exception as error:
        print(f"FAIL paired inputs phase={phase} class={type(error).__name__}", file=sys.stderr)
        return 1
    print(f"PASS paired inputs elapsed_ms={(time.monotonic_ns() - start) // 1_000_000}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
