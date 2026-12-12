"""Pinned direct-boot files for ADR 0101's two disposable x86-64 TCG boots.

The trusted staging job qualifies the checkout and stock tools, keeps the job
private, and seals the returned bytes once for both boots. The reviewed base
must supply real mount directories /dev /etc/userdb /run /var /tmp /proc /sys,
the systemd executable and its runtime closure. Keep the proof port raw.
"""
import hashlib
import os
from pathlib import Path
import stat
import struct
import tarfile
import tempfile

if __package__:
    from . import boots, qemu_runtime as runtime
else:
    import boots
    import qemu_runtime as runtime


# Resolute main amd64 release. In the matching linux-modules-7.0.0-14-generic
# 7.0.0-14.14, boot/config-7.0.0-14-generic (SHA256 below) has =y for
# VIRTIO, VIRTIO_PCI, VIRTIO_PCI_LEGACY, VIRTIO_BLK, VIRTIO_CONSOLE, EXT4_FS,
# JBD2, FS_MBCACHE, BLK_DEV_INITRD, BINFMT_ELF, DEVTMPFS, TMPFS, PROC_FS,
# SYSFS and CGROUPS. No module archive or userspace loader needed at boot.
# config SHA256 2647ebe7e9dcb0a319dff173a9b4f932cdefd6dfaed5908e25784bc9db6c0788
_RELEASE = "7.0.0-14-generic"
_PACKAGE = f"linux-image-{_RELEASE}"
_VERSION = "7.0.0-14.14"
_DEB = (16998120, "e08c352cfca2fdef34f216cb67dae41712abfc8d76e983d8608f95486aa2ee6b")
_KERNEL = (17275272, "6f11cd68fc0d181bb4f9a72e2d0ec6a1c2a69a59f7b9bd6bf9538630d1102456")
_SOURCE = (2964, "edf0b4fa34b22fbfe8eead14f96702cbf39991953f2726a65631858cb0a82603")
_INITRD_SHA256 = "1579f967902fbe2f6ece08b0f95286f0e460e36a054bc48212547c8efc2dc654"


def _require(ok):
    if not ok:
        raise ValueError("paired boot files refused")


def _kernel(tmp, deadline):
    # Like qemu_runtime, isolate apt configuration (including hooks), lists,
    # archives and status. Download only the signed kernel, never install.
    for directory in ("etc/apt.conf.d", "etc/sources.list.d", "etc/preferences.d",
                      "state/lists/partial", "cache/archives/partial", "log"):
        (tmp / directory).mkdir(parents=True)
    (tmp / "status").touch()
    (tmp / "config").write_text(
        f'Dir::Etc "{tmp}/etc";\nDir::State "{tmp}/state";\n'
        f'Dir::State::status "{tmp}/status";\nDir::Cache "{tmp}/cache";\n'
        f'Dir::Log "{tmp}/log";\nAPT::Architecture "amd64";\nAcquire::Languages "none";\n',
        encoding="ascii",
    )
    (tmp / "etc/sources.list").write_text(
        "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
        "https://archive.ubuntu.com/ubuntu resolute main\n", encoding="ascii",
    )
    runtime._run(tmp, deadline, "/usr/bin/apt-get", "update", "--error-on=any")
    runtime._run(tmp, deadline, "/usr/bin/apt-get", "download", f"{_PACKAGE}={_VERSION}")
    deb = tmp / f"{_PACKAGE}_{_VERSION}_amd64.deb"
    runtime._check(deb, *_DEB, deadline)
    with tempfile.TemporaryFile(dir=tmp) as payload:
        runtime._run(tmp, deadline, "/usr/bin/dpkg-deb", "--fsys-tarfile", deb, output=payload)
        payload.seek(0)
        kernel = None
        with tarfile.open(fileobj=payload, mode="r:") as archive:
            for member in archive:
                runtime._left(deadline)
                if member.name != f"./boot/vmlinuz-{_RELEASE}":
                    continue
                _require(kernel is None and member.type == tarfile.REGTYPE
                         and member.size == _KERNEL[0])
                with archive.extractfile(member) as stream:
                    kernel = stream.read(member.size)
                _require((len(kernel), hashlib.sha256(kernel).hexdigest()) == _KERNEL)
        _require(kernel is not None)
    return kernel


def _elf(code):
    # One RX load mapping, entry immediately after the two program headers.
    # Explicit non-executable stack. No linker layout, build ID or host paths.
    base = 0x400000
    header = struct.Struct("<16sHHIQQQIHHHHHH")
    segment = struct.Struct("<IIQQQQQQ")
    start = header.size + 2 * segment.size
    size = start + len(code)
    return (
        header.pack(b"\x7fELF\x02\x01\x01", 2, 62, 1, base + start, header.size, 0, 0,
                    header.size, segment.size, 2, 0, 0, 0)
        + segment.pack(1, 5, 0, base, base, size, size, 4096)
        + segment.pack(0x6474e551, 6, 0, 0, 0, 0, 0, 16)
        + code
    )


def _newc(init):
    # Linux initramfs accepts uncompressed newc. Fixed order, numeric root,
    # no host timestamps or inode numbers. The kernel opens console before init.
    data = bytearray()
    entries = (
        ("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("newroot", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("init", stat.S_IFREG | 0o500, init, 0, 0),
        ("TRAILER!!!", 0, b"", 0, 0),
    )
    for ino, (name, mode, content, major, minor) in enumerate(entries, 1):
        fields = (ino, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0, len(content),
                  0, 0, major, minor, len(name) + 1, 0)
        data.extend(("070701" + "".join(f"{n:08x}" for n in fields) + name + "\0").encode("ascii"))
        data.extend(bytes(-len(data) % 4))
        data.extend(content)
        data.extend(bytes(-len(data) % 4))
    data.extend(bytes(-len(data) % 512))
    return bytes(data)


def _initrd(tmp, deadline):
    source = Path(__file__).with_suffix(".S")
    runtime._check(source, *_SOURCE, deadline)
    runtime._run(tmp, deadline, "/usr/bin/as", "--64", "--fatal-warnings", "-o", "init.o", source)
    runtime._run(tmp, deadline, "/usr/bin/objcopy", "-O", "binary", "-j", ".text",
                 "init.o", "init.bin")
    path = tmp / "init.bin"
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 4096)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(os.path.samestat(info, os.fstat(stream.fileno())))
        code = stream.read(info.st_size + 1)
    _require(len(code) == info.st_size)
    initrd = _newc(_elf(code))
    _require(hashlib.sha256(initrd).hexdigest() == _INITRD_SHA256)
    return initrd


def build_boot_files(job: Path, deadline_ns: int) -> tuple[bytes, bytes]:
    """Return (signed bzImage, reproducible initramfs) under the pair's cutoff."""
    runtime._left(deadline_ns)
    boots._host()
    runtime._host(job)
    runtime._private(job)
    with tempfile.TemporaryDirectory(dir=job) as scratch:
        tmp = Path(scratch)
        initrd = _initrd(tmp, deadline_ns)
        kernel = _kernel(tmp, deadline_ns)
    runtime._left(deadline_ns)
    return kernel, initrd
