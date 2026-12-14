"""Private host staging for the Proof 3 boot. No mounts, installs or root.

Everything runs as the ordinary hosted runner user with zero capabilities
(`boots._host`) under the one budget that starts before checkout. Stock tools
are checked like proof 2 (`stage._stock`). The four boot inputs are sealed,
read-only memfds; the root and account images are read back through stock
debugfs before the pinned QEMU runtime is staged and rechecked.
"""

from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

if __package__:
    from . import dispatch, pinned, protocol, rootfs
else:
    import dispatch
    import pinned
    import protocol
    import rootfs

stage = pinned.stage
boots = pinned.boots


def _require(ok):
    if not ok:
        raise ValueError("entry proof staging refused")


def admit(start, deadline):
    """The runner, the single dispatch context and the job tree, before work."""
    stage._admit_host(start, deadline)
    dispatch.context()
    pinned.qemu_runtime._host(Path(os.environ["RUNNER_TEMP"]))


@contextmanager
def private_build():
    # A fixed, fresh private job tree outside the checkout. Never reuse state.
    parent = Path(os.environ["RUNNER_TEMP"])
    _require(parent.is_absolute() and parent.resolve(strict=True) == parent
             and not parent.is_relative_to(rootfs.ROOT))
    work = parent / "arxcovo-entry-build"
    work.mkdir(mode=0o700)
    original = work.lstat()
    try:
        yield work
    finally:
        _require(os.path.samestat(original, work.lstat()))
        shutil.rmtree(work)


def _reader(work, debugfs, deadline, blob):
    def read(command):
        return stage._run(work, deadline, debugfs, "-R", command, f"/proc/self/fd/{blob.fd}",
                          pass_fds=(blob.fd,))
    return read


def _accounts_expected():
    expected = pinned.readback._overlay(pinned.account_images._userdb_tar(changed=False))
    _require(len(expected) == 18)  # Name and UID records for 9 fixed users.
    return expected


def control_account_image(job, mke2fs, deadline):
    """Only the fixed control account view the frozen initramfs mounts.

    The same frozen builder steps as `account_images.build_userdb_images`,
    without its second (changed) image, which Proof 3 never boots.
    """
    images = pinned.account_images
    images._remaining(deadline)
    images._check_job(job, mke2fs, images._caller_uid())
    with tempfile.TemporaryDirectory(prefix="account-", dir=job) as work:
        image = images._build_one(Path(work), mke2fs, images._userdb_tar(changed=False), deadline)
    images._remaining(deadline)
    return image


@contextmanager
def staged(start, deadline, binaries, *, api_token):
    """Yield launchable protocol.Inputs bound to this budget, then clean up."""
    admit(start, deadline)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as scratch, ExitStack() as stack:
        work = Path(scratch)
        pinned.qemu_runtime._host(work)
        pinned.qemu_runtime._private(work)
        print("verify stock tools and checkout", flush=True)
        git = stage._stock(work, deadline, "/usr/bin/git")
        head = stage._run(Path.cwd(), deadline, git, "rev-parse", "--verify", "HEAD")
        _require(head.strip() == os.environ["GITHUB_SHA"].encode("ascii"))
        for name in ("as", "objcopy", "timeout", "apt-get", "dpkg-deb"):
            stage._stock(work, deadline, "/usr/bin/" + name)
        mke2fs = stage._stock(work, deadline, "/usr/sbin/mke2fs", copy=True)
        debugfs = stage._stock(work, deadline, "/usr/sbin/debugfs", copy=True)

        print("stage pinned kernel and initramfs", flush=True)
        kernel, initrd = pinned.kernel_stage.build_boot_files(work, deadline)
        _require((len(kernel), hashlib.sha256(kernel).hexdigest()) == pinned.kernel_stage._KERNEL
                 and hashlib.sha256(initrd).hexdigest() == pinned.kernel_stage._INITRD_SHA256)
        print("stage pinned systemd 259.5 root with the unmodified arxd.service", flush=True)
        root, extra = rootfs.build_root(work, mke2fs, binaries, deadline)
        # The frozen initramfs requires vdb at /etc/userdb; reuse the fixed
        # control account view. Proof 3 reads no account from it.
        accounts = control_account_image(work, mke2fs, deadline)
        blobs = tuple(stack.enter_context(stage._seal(data, deadline, disk=i >= 2))
                      for i, data in enumerate((kernel, initrd, root, accounts)))
        del kernel, initrd, root, accounts
        _require(len({b.fd for b in blobs}) == len({b.sha256 for b in blobs}) == 4)

        print("read back the sealed root and account images", flush=True)
        rootfs.verify_tree(_reader(work, debugfs, deadline, blobs[2]), rootfs.expected_root(extra))
        pinned.readback._tree(_reader(work, debugfs, deadline, blobs[3]), _accounts_expected())

        print("stage pinned QEMU", flush=True)
        runtime = pinned.qemu_runtime.stage_runtime(work, deadline)
        version = stage._run(runtime, deadline, runtime / "ld-linux-x86-64.so.2",
                             "--inhibit-cache", "--library-path", runtime / "lib",
                             runtime / "qemu-system-x86_64", "--version")
        _require(version.startswith(b"QEMU emulator version 10.2.1"))
        pinned.qemu_runtime.verify_runtime(runtime, deadline)
        for i, blob in enumerate(blobs):
            boots._verify(blob, deadline, disk=i >= 2)
        # Recheck main and the dispatch history after build and staging,
        # before any input becomes launchable.
        dispatch.confirm(deadline, token=api_token)
        inputs = protocol.Inputs(*blobs, runtime, pinned.qemu_runtime.verify_runtime)
        token = protocol._active.set((inputs, start, deadline))
        try:
            yield inputs
        finally:
            protocol._active.reset(token)
    boots._left(deadline)
