"""Private host staging for the two Proof 3 boots. No mounts, installs or root.

Everything runs as the ordinary hosted runner user with zero capabilities
(`boots._host`) under the one budget that starts before checkout. Stock tools
are checked like proof 2 (`stage._stock`). The five boot inputs (kernel,
initrd, root and the control and changed account images) are sealed,
read-only memfds. Before anything can launch, `_prepare` reads the root and
both account images back through stock debugfs, proves the root's ext4 fit,
closes the GNU programs' loader, transitive and late NSS dependencies over
the sealed root (`elfdeps`), checks the read-back `release.sha256`, compares
the independent Python v3 launch closure with the product's own Rust
`launch_closure` (the host closure probe) over the read-back B1 and `arxd`
digests, and reverifies every seal.

`staged()` (live, dispatched) then stages the pinned QEMU runtime, rechecks
the dispatch history and binds launchable `protocol.Inputs`. `sized()` (the
pull-request sizing mode) stops after `_prepare`: it never stages QEMU,
issues `Inputs`, contacts the dispatch API or boots a guest.
"""

from collections.abc import Mapping
import tarfile
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
from typing import NamedTuple

if __package__:
    from . import binaries, dispatch, elfdeps, pinned, protocol, rootfs
else:
    import binaries
    import dispatch
    import elfdeps
    import pinned
    import protocol
    import rootfs

stage = pinned.stage
boots = pinned.boots
_ACCOUNT_RECORDS = 18  # Name and UID records for 9 fixed users.
GNU_PROGRAMS = (rootfs.LOOKUP, rootfs.OBSERVER)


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


def accounts_expected(changed):
    expected = pinned.readback._overlay(pinned.account_images._userdb_tar(changed=changed))
    _require(len(expected) == _ACCOUNT_RECORDS)
    return expected


class SealedTree(Mapping):
    """Regular files of the sealed root, read back on demand by SHA-256."""

    def __init__(self, read, expected):
        self._read = read
        self._files = {name: (size, digest) for name, (_, size, digest) in expected.items()
                       if digest is not None}
        self._cache = {}

    def __iter__(self):
        return iter(self._files)

    def __len__(self):
        return len(self._files)

    def __contains__(self, name):
        return name in self._files

    def __getitem__(self, name):
        if name not in self._cache:
            size, digest = self._files[name]
            data = self._read("cat /" + name)
            _require(len(data) == size and hashlib.sha256(data).hexdigest() == digest)
            self._cache[name] = data
        return self._cache[name]


def compare_closure(probe_output, b1, arxd, held):
    """The Rust probe, the independent encoder and the build-time value agree."""
    expected = binaries.launch_closure(hashlib.sha256(b1).digest(), hashlib.sha256(arxd).digest())
    _require(probe_output == expected == held)
    return expected


def _probe(work, deadline, data, b1, arxd):
    path = work / "closure-probe"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o700), "wb") as out:
        out.write(data)
    output = stage._run(work, deadline, path, hashlib.sha256(b1).hexdigest(), hashlib.sha256(arxd).hexdigest())
    path.unlink()
    _require(len(output) == 65 and output.endswith(b"\n"))
    return output[:64].decode("ascii")


class Sealed(NamedTuple):
    blobs: tuple  # kernel, initrd, root, control, changed
    work: Path
    fit: dict


# Compare these object identities across both sizing jobs and the frozen
# checkout. Include the workflow and staging code, even for a recipe-only
# change. Documentation outside these trees cannot affect the result.
BUILD_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates", "vendor", "packaging/linux",
                "scripts/build-linux-release.py", "scripts/run-static-sqlite.py", "scripts/check-bound-sqlite.py",
                "tools/ci/linux-static-sqlite.py", "tools/ci/entry_verify", "tools/ci/entry_proof",
                "tools/ci/paired_nss", ".github/workflows/linux-entry-proof-live.yml")


def input_fingerprint(objects):
    rows = objects.splitlines()
    _require(len(rows) == len(BUILD_INPUTS) and all(len(row) == 40 and
             not set(row) - set(b"0123456789abcdef") for row in rows))
    return hashlib.sha256(b"".join(path.encode("ascii") + b"\0" + row + b"\n"
                                   for path, row in zip(BUILD_INPUTS, rows))).hexdigest()


def _tools(work, deadline):
    print("verify stock tools and checkout", flush=True)
    git = stage._stock(work, deadline, "/usr/bin/git")
    head = stage._run(Path.cwd(), deadline, git, "rev-parse", "--verify", "HEAD")
    _require(head.strip() == os.environ["GITHUB_SHA"].encode("ascii"))
    objects = stage._run(Path.cwd(), deadline, git, "rev-parse", *(f"HEAD:{path}" for path in BUILD_INPUTS))
    print(f"entry build inputs sha256={input_fingerprint(objects)}", flush=True)
    for name in ("as", "objcopy", "timeout", "apt-get", "dpkg-deb"):
        stage._stock(work, deadline, "/usr/bin/" + name)
    return (stage._stock(work, deadline, "/usr/sbin/mke2fs", copy=True),
            stage._stock(work, deadline, "/usr/sbin/debugfs", copy=True))


# From the matching signed linux-modules package, pinned in kernel_stage.py.
CONFIG_SHA = "2647ebe7e9dcb0a319dff173a9b4f932cdefd6dfaed5908e25784bc9db6c0788"


def verify_config(config):
    _require(hashlib.sha256(config).hexdigest() == CONFIG_SHA)
    lines = config.splitlines()
    for key in (b"CONFIG_SECCOMP_FILTER", b"CONFIG_CHECKPOINT_RESTORE"):
        _require([line for line in lines if line.startswith(key + b"=")] == [key + b"=y"])


def boot_files(work, deadline):
    # Keep the kernel builder's isolated, signed apt lists for one more
    # download. Never install the modules or extract paths from the archive.
    k, runtime = pinned.kernel_stage, pinned.qemu_runtime
    boots._host()
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        tmp = Path(scratch)
        initrd = k._initrd(tmp, deadline)
        kernel = k._kernel(tmp, deadline)
        package = f"linux-modules-{k._RELEASE}"
        runtime._run(tmp, deadline, "/usr/bin/apt-get", "download", f"{package}={k._VERSION}")
        deb = tmp / f"{package}_{k._VERSION}_amd64.deb"
        _require(deb.is_file() and not deb.is_symlink() and 0 < deb.stat().st_size <= 256 * 1024**2)
        with tempfile.TemporaryFile(dir=tmp) as payload:
            runtime._run(tmp, deadline, "/usr/bin/dpkg-deb", "--fsys-tarfile", deb, output=payload)
            payload.seek(0)
            with tarfile.open(fileobj=payload, mode="r:") as archive:
                found = False
                for member in archive:
                    boots._left(deadline)
                    if member.name == f"./boot/config-{k._RELEASE}":
                        _require(not found and member.isreg() and 0 < member.size <= 1024**2)
                        verify_config(archive.extractfile(member).read(member.size))
                        found = True
                _require(found)
    print(f"PASS kernel config seccomp_filter checkpoint_restore sha256={CONFIG_SHA}", flush=True)
    return kernel, initrd


@contextmanager
def _prepare(deadline, build):
    """Yield the five sealed, read-back and reverified inputs, then clean up."""
    _require(isinstance(build, binaries.Build))
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as scratch, ExitStack() as stack:
        work = Path(scratch)
        pinned.qemu_runtime._host(work)
        pinned.qemu_runtime._private(work)
        mke2fs, debugfs = _tools(work, deadline)

        print("stage pinned kernel and initramfs", flush=True)
        kernel, initrd = boot_files(work, deadline)
        _require((len(kernel), hashlib.sha256(kernel).hexdigest()) == pinned.kernel_stage._KERNEL
                 and hashlib.sha256(initrd).hexdigest() == pinned.kernel_stage._INITRD_SHA256)
        print("stage pinned systemd 259.5 root with the shipping arxd and arx-lookup units", flush=True)
        root, extra = rootfs.build_root(work, mke2fs, build.files, deadline)
        # The frozen initramfs mounts vdb at /etc/userdb. Boot A attaches the
        # control view (primary gid 1072), boot B the changed one (1073).
        images = pinned.account_images.build_userdb_images(work, mke2fs, deadline)
        inputs = (kernel, initrd, root, images.control, images.changed)
        blobs = tuple(stack.enter_context(stage._seal(data, deadline, disk=i >= 2))
                      for i, data in enumerate(inputs))
        del kernel, initrd, root, images, inputs
        _require(len({b.fd for b in blobs}) == len({b.sha256 for b in blobs}) == 5)

        print("read back the sealed root and both account images", flush=True)
        read_root = _reader(work, debugfs, deadline, blobs[2])
        expected = rootfs.expected_root(extra)
        rootfs.verify_tree(read_root, expected)
        fit = rootfs.fit(read_root)
        print(f"root fit image_bytes={rootfs.IMAGE_SIZE} used_bytes={fit['used_bytes']} "
              f"free_blocks={fit['free_blocks']} block_size={fit['block_size']}", flush=True)
        for blob, changed in ((blobs[3], False), (blobs[4], True)):
            pinned.readback._tree(_reader(work, debugfs, deadline, blob), accounts_expected(changed))

        print("close the sealed GNU loader, transitive and late NSS dependencies", flush=True)
        tree = SealedTree(read_root, expected)
        objects = elfdeps.closure(tree, GNU_PROGRAMS)
        for name in sorted(objects):
            print(f"guest dynamic object={name} sha256={hashlib.sha256(tree[name]).hexdigest()}", flush=True)

        print("compare the launch closure over the sealed release images", flush=True)
        b1, arxd = tree[rootfs.B1], tree[rootfs.ARXD]
        rootfs.check_manifest(tree[rootfs.MANIFEST], {path: tree[path] for _, path in rootfs.RELEASE})
        for name, path in rootfs.RELEASE:
            _require(hashlib.sha256(tree[path]).hexdigest() == build.digests[name])
        closure = compare_closure(_probe(work, deadline, build.probe, b1, arxd), b1, arxd, build.closure)
        print(f"PASS launch closure v3 Rust == independent == held {closure}", flush=True)
        for i, blob in enumerate(blobs):
            boots._verify(blob, deadline, disk=i >= 2)
        yield Sealed(blobs, work, fit)
    boots._left(deadline)


@contextmanager
def staged(start, deadline, build, *, api_token):
    """Yield launchable protocol.Inputs bound to this budget, then clean up."""
    admit(start, deadline)
    with _prepare(deadline, build) as sealed:
        print("stage pinned QEMU", flush=True)
        runtime = pinned.qemu_runtime.stage_runtime(sealed.work, deadline)
        version = stage._run(runtime, deadline, runtime / "ld-linux-x86-64.so.2",
                             "--inhibit-cache", "--library-path", runtime / "lib",
                             runtime / "qemu-system-x86_64", "--version")
        _require(version.startswith(b"QEMU emulator version 10.2.1"))
        pinned.qemu_runtime.verify_runtime(runtime, deadline)
        for i, blob in enumerate(sealed.blobs):
            boots._verify(blob, deadline, disk=i >= 2)
        # Recheck main and the dispatch history after build and staging,
        # before any input becomes launchable.
        dispatch.confirm(deadline, token=api_token)
        inputs = protocol.Inputs(*sealed.blobs, runtime, pinned.qemu_runtime.verify_runtime)
        token = protocol._active.set((inputs, start, deadline))
        try:
            yield inputs
        finally:
            protocol._active.reset(token)


def sized(deadline, build):
    """The sizing mode: everything up to the sealed read-back, then stop.

    Returns the root fit and the five sealed input sizes. It never stages
    QEMU, binds `protocol.Inputs` or reaches the dispatch API.
    """
    with _prepare(deadline, build) as sealed:
        sizes = {name: blob.size for name, blob in
                 zip(("kernel", "initrd", "root", "control", "changed"), sealed.blobs)}
        return sealed.fit, sizes
