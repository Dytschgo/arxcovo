"""Job-local host tools for ADR 0101. Never install or run package code here.

The trusted job owns a fresh private work directory through both boots and
cleanup. Pass stage_runtime(work, deadline_ns) and verify_runtime to Inputs.
The caller checks authorization, head, capacity and credentials (boots._host).

qemu_runtime.lock pins Resolute release main binary-amd64 (including all).
Each package=version, size, SHA256 is followed by regular archive member,
runtime name, size, SHA256 rows. Library names are the recursive DT_NEEDED
closure by SONAME, plus libgcc_s for glibc's pthread_exit unwinder. This x86
binary includes TCG. No external modules are needed for the headless pc pair.
"""
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time


LOCK_SHA256 = "f732ec3897fbc19997d23c263b0cf0ef6f3d935406d1798987d5d39b98e85289"
PROGRAMS = ("ld-linux-x86-64.so.2", "qemu-system-x86_64")
DIRECTORIES = ("lib", "modules", "share")
IMAGE_VERSIONS = frozenset({"20261129.15.1", "20261214.36.1"})


def _require(ok):
    if not ok:
        raise ValueError("QEMU runtime refused")


def _pins():
    with Path(__file__).with_suffix(".lock").open("rb") as stream:
        data = stream.read(16384)
    _require(hashlib.sha256(data).hexdigest() == LOCK_SHA256)
    packages = {}
    for line in data.decode("ascii").splitlines():
        if line.startswith("  "):
            member, name, size, sha = line.split()
            files[name] = (member, int(size), sha)
        else:
            spec, size, sha = line.split()
            files = {}
            packages[spec] = (int(size), sha, files)
    return packages


PACKAGES = _pins()


def _left(deadline_ns):
    ns = deadline_ns - time.monotonic_ns()
    if not 0 < ns <= 780_000_000_000:
        raise TimeoutError
    return ns / 1_000_000_000


def _host(work):
    _require(sys.platform == "linux" and os.uname().machine == "x86_64")
    for ids in (os.getresuid(), os.getresgid()):
        _require(len(set(ids)) == 1 and ids[0] != 0)
    _require(0 not in os.getgroups() and re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(work)))
    info = platform.freedesktop_os_release()
    _require(info["ID"] == "ubuntu" and info["VERSION_ID"] == "26.04"
             and info["VERSION"].startswith("26.04.1 LTS "))
    expected = {"RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux",
                "RUNNER_ARCH": "X64", "ImageOS": "ubuntu26"}
    _require(all(os.environ.get(k) == v for k, v in expected.items()))
    _require(os.environ.get("ImageVersion") in IMAGE_VERSIONS)


def _owned(info, mode):
    _require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode)


def _private(path):
    _require(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode))
    _owned(info, 0o700)


def _check(path, size, pin, deadline, mode=None):
    _left(deadline)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size)
    if mode is not None:
        _owned(info, mode)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(os.path.samestat(info, os.fstat(stream.fileno())))
        for _ in range(0, size, 1024**2):
            _left(deadline)
            digest.update(stream.read(1024**2))
        _require(not stream.read(1) and digest.hexdigest() == pin)


def _mode(name):
    return 0o500 if name in PROGRAMS else 0o400


def verify_runtime(root: Path, deadline_ns: int) -> None:
    """Recheck the entire tree against checkout pins before each launch."""
    _left(deadline_ns)
    _private(root)
    files = {name: pin for _, _, group in PACKAGES.values() for name, pin in group.items()}
    for directory in ("", *DIRECTORIES):
        path = root / directory
        if directory:
            _private(path)
        expected = {Path(name).name for name in files if Path(name).parent == Path(directory)}
        if not directory:
            expected.update(DIRECTORIES)
        for entry in path.iterdir():
            _left(deadline_ns)
            _require(entry.name in expected)
            expected.remove(entry.name)
        _require(not expected)
    for name, (_, size, sha) in files.items():
        _check(root / name, size, sha, deadline_ns, _mode(name))
    _left(deadline_ns)


def _run(tmp, deadline, *argv, output=subprocess.DEVNULL):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "TMPDIR": str(tmp), "LC_ALL": "C",
           "APT_CONFIG": str(tmp / "config")}
    # GNU timeout also stops acquisition/decompression children.
    result = subprocess.run(
        ["/usr/bin/timeout", "--signal=KILL", f"{_left(deadline):.9f}s", *argv],
        cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
    )
    _left(deadline)
    _require(result.returncode == 0)


def _download(tmp, deadline):
    # APT_CONFIG is read first. Isolate even apt.conf.d hooks and dpkg status.
    for name in ("etc/apt.conf.d", "etc/sources.list.d", "etc/preferences.d",
                 "state/lists/partial", "cache/archives/partial", "log"):
        (tmp / name).mkdir(parents=True)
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
    _run(tmp, deadline, "/usr/bin/apt-get", "update", "--error-on=any")
    _run(tmp, deadline, "/usr/bin/apt-get", "download", *PACKAGES)


def _copy(tmp, deb, root, files, deadline):
    # Never unpack a tree or follow package symlinks. Read only pinned members.
    with tempfile.TemporaryFile(dir=tmp) as payload:
        _run(tmp, deadline, "/usr/bin/dpkg-deb", "--fsys-tarfile", deb, output=payload)
        payload.seek(0)
        with tarfile.open(fileobj=payload, mode="r:") as archive:
            for name, (source, size, _) in files.items():
                _left(deadline)
                member = archive.getmember("./" + source)
                _require(member.isfile() and member.size == size)
                path = root / name
                with archive.extractfile(member) as src, path.open("xb") as dst:
                    for _ in range(0, size, 1024**2):
                        _left(deadline)
                        dst.write(src.read(1024**2))
                path.chmod(_mode(name))


def stage_runtime(work: Path, deadline_ns: int) -> Path:
    """Return the verified private runtime. The caller cleans up work on exit."""
    _left(deadline_ns)
    _host(work)
    _private(work)
    root = work / "runtime"
    root.mkdir(mode=0o700)
    for directory in DIRECTORIES:
        (root / directory).mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        tmp = Path(scratch)
        _download(tmp, deadline_ns)
        for spec, (size, sha, files) in PACKAGES.items():
            name = spec.split("=")[0]
            deb, = tmp.glob(f"{name}_*.deb")
            _check(deb, size, sha, deadline_ns)
            _copy(tmp, deb, root, files, deadline_ns)
    verify_runtime(root, deadline_ns)
    return root
