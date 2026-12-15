"""The Proof 3 guest root: pinned `systemd 259.5`, the shipping units, arxd.

The package set, account overlay, ext4 formatter settings, kernel and
initramfs are the frozen proof 2 pins (`tools/ci/paired_nss`). This module adds
only the Proof 3 entries below. `packaging/linux/arxd.service`, its
standard-rights drop-in, `arx-lookup.service` and the lookup's sysusers file
are copied byte for byte from their reviewed pins. There is no lookup
drop-in and no other `arxd` drop-in: the lookup's enrollment check refuses
any extra one. Nothing enables or starts either unit: only the driver starts
units, through PID 1's private bus. The accounts, including the static
locked `arx-lookup` 982 and the observer's `arx-observer` 981, are the frozen
overlay; the owner config binds the overlay's `fixture` account.

The driver unit orders itself `Before=arxd.service`. In `systemd 259.5` a
file dependency adds a `References=`/`ReferencedBy=` edge
(`load-fragment.c` `config_parse_unit_deps`, `unit_add_dependency` with
`add_reference`), and `unit_gc_sweep` keeps every unit referenced by a unit
that cannot be collected. While the driver runs, PID 1 therefore never
unloads the inactive `arxd.service` between activations, across
`ResetFailedUnit`, `StopUnit` or `Reload`, so the clean-stop record the
driver reads back is the one that activation left, not a freshly loaded
blank unit. Ordering pulls nothing in and starts nothing, and the driver is
`Type=exec`, so it has no pending job that `arxd.service` could wait on. The
driver unit alone requires and orders after `dbus.service` and
`systemd-userdbd.service`, so both are active before the first lookup.

Image fit (ADR 0101 D2-3, 256 MiB root): `mke2fs -d` must populate the whole
tree into the fixed 268,435,456-byte image, the staged executables stay
within a 200 MiB aggregate bound, and after sealing `fit()` reads the ext4
superblock back through stock `debugfs -R stats` (magic `0xEF53`, block
count times block size exactly 256 MiB, free blocks and inodes within their
totals) while `verify_tree` reads every file back by SHA-256.
"""

import hashlib
import io
import json
import re
from pathlib import Path, PurePosixPath
import stat
import tarfile
import tempfile

if __package__:
    from . import pinned
else:
    import pinned

ROOT = Path(__file__).resolve().parents[3]
PACKAGING = ROOT / "packaging/linux"
# The reviewed bytes this proof exercises. A revision needs a new audit
# (ADR 0101, "Activation floor"), so a changed file refuses staging.
PINS = {
    "etc/systemd/system/arxd.service":
        ("arxd.service", 641, "cf0e303d37310226d09ea7ca466f14777edba2c45775c5245af615766ef74419"),
    "etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf":
        ("50-arxcovo-standard-rights.conf", 146,
         "b431fc7b17fb6bd221c5745596dd2e5ccf550e39fdb14fcf83afbfc4824c642b"),
    "etc/systemd/system/arx-lookup.service":
        ("arx-lookup.service", 882, "88e969be17b04e4a2c07ec18b010789efecde88eb42172e60af893a7b2341912"),
    "etc/sysusers.d/arx-lookup.conf":
        ("arx-lookup.sysusers.conf", 196, "b67388043a1b13fde3dae43aefd070922edfd688fe4930cebb54d8f11e077847"),
}

_SYSTEM = "etc/systemd/system/"
UNIT = _SYSTEM + "arxd.service"
DROPIN = _SYSTEM + "arxd.service.d/50-arxcovo-standard-rights.conf"
LOOKUP_UNIT = _SYSTEM + "arx-lookup.service"
SYSUSERS = "etc/sysusers.d/arx-lookup.conf"
ARXD = "usr/local/libexec/arxcovo/arxd"
B1 = "usr/local/libexec/arxcovo/arxcovo-b1"
LOOKUP = "usr/local/libexec/arxcovo/arx-lookup"
MANIFEST = "usr/local/libexec/arxcovo/release.sha256"
DRIVER = "usr/libexec/arxcovo-proof/entry-driver"
OBSERVER = "usr/libexec/arxcovo-proof/nss-observer"
CONFIG = "etc/arxcovo/arxd.json"
# Manifest order (`scripts/build-linux-release.py` ORDER).
RELEASE = (("arxcovo-b1", B1), ("arx-lookup", LOOKUP), ("arxd", ARXD))
BINARIES = (ARXD, B1, LOOKUP, DRIVER, OBSERVER)
IMAGE_SIZE = 256 * 1024**2
MAX_BINARY = 128 * 1024**2
# Fail-closed aggregate of every staged executable, with its own label.
MAX_EXECUTABLES = 200 * 1024**2
MANIFEST_MAX = 512

# Ordinary standard-rights inventory that `arxd service run` reads before
# READY=1, bound to the overlay's Linux owner `fixture` (uid 1061, primary
# gid 1072). Exactly one of `owner` and `build_account` may appear
# (`service/config.rs`); this profile has no build account. The client is
# the same local user (/bin/sh).
SERVICE_CONFIG = json.dumps({
    "schema": "arxd-service/1",
    "client": {"identity": "1061"},
    "owner": {"identity": "1061", "linux_account": {"login": "fixture", "primary_gid": 1072}},
    "rights": "standard",
    "workspace": "/work",
    "environment": {"PATH": "/usr/bin"},
    "limits": {"max_concurrent_runs": 1, "memory_bytes": 1073741824, "pids": 64},
    "agents": [{"principal": "entry-proof",
                "token_sha256": hashlib.sha256(b"arx-entry-proof").hexdigest()}],
    "granted_batch_right": False,
}, sort_keys=True, separators=(",", ":")).encode("ascii")

# The driver owns the raw port. StandardInput=socket hands it fd 0; nothing
# else in the guest opens the exclusive virtio device.
DRIVER_SOCKET = (
    b"[Socket]\nListenSpecial=/dev/vport0p1\nWritable=yes\n"
    b"Service=arx-entry-proof.service\n"
)
DRIVER_SERVICE = (
    b"[Unit]\n"
    b"Description=Arxcovo Proof 3 entry driver\n"
    b"Requires=arx-entry-proof.socket dbus.socket dbus.service systemd-userdbd.socket systemd-userdbd.service\n"
    b"After=arx-entry-proof.socket dbus.socket dbus.service systemd-userdbd.socket systemd-userdbd.service\n"
    b"Before=arxd.service\n"
    b"StartLimitIntervalSec=infinity\n"
    b"StartLimitBurst=1\n"
    b"SuccessAction=poweroff-force\n"
    b"FailureAction=poweroff-force\n"
    b"[Service]\n"
    # PID 1 must own the empty parent before the first inotify watch.
    b"RuntimeDirectory=arxcovo\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
    b"Type=exec\n"
    b"StandardInput=socket\n"
    b"StandardOutput=null\n"
    b"StandardError=null\n"
    b"LimitCORE=0\n"
    b"Restart=no\n"
    b"RuntimeMaxSec=600s\n"
    b"TimeoutStopSec=5s\n"
    b"ExecStart=/usr/libexec/arxcovo-proof/entry-driver\n"
)
DEFAULT_TARGET = (
    b"[Unit]\nDescription=Arxcovo Proof 3 entry lifecycle\n"
    b"Requires=arx-entry-proof.socket arx-entry-proof.service\n"
)

# usr/sbin keeps the split layout, so PID 1's default_PATH() is the pinned
# /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin (ADR 0101, PATH row).
_DIRECTORIES = {"usr/sbin", "etc/arxcovo", "etc/sysusers.d", "etc/systemd/system/arxd.service.d"}
_PRIVATE_DIRECTORIES = {"etc/arxcovo": 0o700}


def _require(ok):
    if not ok:
        raise ValueError("entry proof root refused")


def _pinned_file(path, length, digest):
    _require(path.is_file() and not path.is_symlink())
    data = path.read_bytes()
    _require((len(data), hashlib.sha256(data).hexdigest()) == (length, digest))
    return data


def units():
    """The verbatim shipping units, drop-in and sysusers file, plus the driver's."""
    pinned_units = {name: _pinned_file(PACKAGING / source, length, digest)
                    for name, (source, length, digest) in PINS.items()}
    return {
        **pinned_units,
        _SYSTEM + "arx-entry-proof.socket": DRIVER_SOCKET,
        _SYSTEM + "arx-entry-proof.service": DRIVER_SERVICE,
        _SYSTEM + "default.target": DEFAULT_TARGET,
    }


def check_manifest(manifest, binaries):
    """`release.sha256` names exactly the three staged release images, in order."""
    _require(type(manifest) is bytes and 0 < len(manifest) <= MANIFEST_MAX)
    lines = manifest.decode("ascii").split("\n")
    _require(lines[-1] == "" and len(lines) == len(RELEASE) + 1)
    for line, (name, path) in zip(lines, RELEASE):
        _require(line == f"{hashlib.sha256(binaries[path]).hexdigest()}  {name}")


def entries(binaries):
    """Root-relative Proof 3 entries for the verified binaries and manifest."""
    _require(type(binaries) is dict and binaries.keys() == {*BINARIES, MANIFEST})
    total = 0
    for name in BINARIES:
        data = binaries[name]
        _require(type(data) is bytes and 0 < len(data) <= MAX_BINARY and data.startswith(b"\x7fELF\x02\x01"))
        total += len(data)
    if total > MAX_EXECUTABLES:
        raise ValueError("entry proof executables over bound")
    check_manifest(binaries[MANIFEST], binaries)
    _require(len({binaries[name] for name in BINARIES}) == len(BINARIES))
    return {**units(), CONFIG: SERVICE_CONFIG, **binaries}


def file_mode(name):
    if name in BINARIES:
        return 0o555
    if name == MANIFEST:
        return 0o644
    if name == CONFIG:
        return 0o600
    if name.startswith(_SYSTEM) or name == SYSUSERS:
        return 0o444
    return pinned.base_stage._mode(name)


def dir_mode(name):
    return _PRIVATE_DIRECTORIES.get(name, 0o755)


def _directories(names):
    directories = set(pinned.base_stage._DIRECTORIES) | _DIRECTORIES
    for name in (*directories, *names):
        path = PurePosixPath(name)
        _require(not path.is_absolute() and ".." not in path.parts and str(path) == name)
        directories.update(str(p) for p in path.parents if p != PurePosixPath("."))
    return directories


def root_tar(stream, packages, extra, deadline):
    """Write the root USTAR: the frozen account overlay, then everything else."""
    stream.write(pinned.account_images.base_overlay())
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="a:", format=tarfile.USTAR_FORMAT) as archive:
        reserved = {member.name for member in archive}
        files = dict(pinned.base_stage._CONFIG)
        for group in (packages, extra):
            _require(files.keys().isdisjoint(group))
            files.update(group)
        directories = _directories(files)
        directories.discard("etc")  # Already present in the overlay.
        _require(reserved.isdisjoint(files) and reserved.isdisjoint(directories)
                 and directories.isdisjoint(files))
        for name in [*sorted(directories | (files.keys() - {MANIFEST})), MANIFEST]:
            pinned.qemu_runtime._left(deadline)
            member = tarfile.TarInfo(name)
            member.uid = member.gid = member.mtime = 0
            if name in directories:
                member.type = tarfile.DIRTYPE
                member.mode = dir_mode(name)
                archive.addfile(member)
            else:
                member.mode = file_mode(name)
                member.size = len(files[name])
                archive.addfile(member, io.BytesIO(files[name]))


def build_root(job, mke2fs, binaries, deadline):
    """Return the immutable ext4 root image bytes under the shared cutoff."""
    extra = entries(binaries)
    pinned.qemu_runtime._left(deadline)
    pinned.qemu_runtime._host(job)
    pinned.qemu_runtime._private(job)
    pinned.account_images._check_job(job, mke2fs, pinned.account_images._caller_uid())
    with tempfile.TemporaryDirectory(prefix="entry-root-", dir=job) as directory:
        work = Path(directory)
        packages = pinned.base_stage._packages(work, deadline)
        source = work / "root.tar"
        with pinned.account_images._private(source) as stream:
            root_tar(stream, packages, extra, deadline)
        image = pinned.base_stage._format(work, mke2fs, source, deadline, IMAGE_SIZE)
    pinned.qemu_runtime._left(deadline)
    return image, extra


# ---------------------------------------------------------------------------
# Independent read-back of the sealed images through stock debugfs.


def expected_root(extra):
    """Reconstruct the root from the checkout pins, not from the built tar."""
    expected = {}
    with tarfile.open(fileobj=io.BytesIO(pinned.account_images.base_overlay()), mode="r:") as overlay:
        for member in overlay:
            _require(member.name not in expected and member.uid == member.gid == 0)
            if member.isdir():
                expected[member.name] = (stat.S_IFDIR | member.mode, None, None)
            else:
                data = overlay.extractfile(member).read()
                expected[member.name] = (stat.S_IFREG | member.mode, len(data),
                                         hashlib.sha256(data).hexdigest())
    files = {}
    for _, _, group in pinned.base_stage.PACKAGES.values():
        for name, (_, length, digest) in group.items():
            files[name] = (length, digest)
    for name, data in (pinned.base_stage._CONFIG | extra).items():
        _require(name not in files)
        files[name] = (len(data), hashlib.sha256(data).hexdigest())
    for name, (length, digest) in files.items():
        _require(name not in expected)
        expected[name] = (stat.S_IFREG | file_mode(name), length, digest)
    for name in _directories(files):
        mode = (stat.S_IFDIR | dir_mode(name), None, None)
        _require(expected.setdefault(name, mode) == mode)
    return expected


def _listing(output):
    # debugfs ls -p: /inode/mode/uid/gid/name/size/ (directories have no size).
    result = {}
    for line in output.decode("ascii").splitlines():
        if not line:
            continue
        start, inode, mode, uid, gid, name, size, end = line.split("/")
        _require(not start and not end and name and name not in result
                 and int(inode) > 0 and uid == gid == "0")
        result[name] = int(mode, 8), int(size) if size else None
    return result


def verify_tree(read, expected):
    """Require exactly the expected tree: no extra unit, drop-in, link or mode."""
    directories = {"": {"lost+found": (stat.S_IFDIR | 0o700, None)}}
    for name, (mode, size, _) in expected.items():
        parent, _, leaf = name.rpartition("/")
        directories.setdefault(parent, {})[leaf] = mode, size
        if stat.S_ISDIR(mode):
            directories.setdefault(name, {})
    for directory, children in directories.items():
        listing = _listing(read("ls -p /" + directory))
        own = expected.get(directory, (stat.S_IFDIR | 0o755, None, None))[:2]
        _require(listing.pop(".", None) == own and listing.pop("..", None) is not None)
        _require(listing == children)
    for name, (_, size, digest) in expected.items():
        if digest is not None:
            data = read("cat /" + name)
            _require(len(data) == size and hashlib.sha256(data).hexdigest() == digest)


_STATS = {"blocks": "Block count", "block_size": "Block size", "free_blocks": "Free blocks",
          "inodes": "Inode count", "free_inodes": "Free inodes"}


def fit(read):
    """The sealed root's own ext4 superblock, read back through debugfs.

    Requires the ext4 magic, exactly `IMAGE_SIZE` bytes of blocks and free
    counts within their totals. Returns the numbers the sizing log prints.
    """
    text = read("stats").decode("ascii")
    _require(re.search(r"^Filesystem magic number:\s+0xEF53$", text, re.MULTILINE))
    values = {}
    for key, label in _STATS.items():
        found = re.findall(rf"^{label}:\s+([0-9]{{1,12}})$", text, re.MULTILINE)
        _require(len(found) == 1)
        values[key] = int(found[0])
    _require(values["block_size"] in (1024, 2048, 4096)
             and values["blocks"] * values["block_size"] == IMAGE_SIZE
             and 0 < values["free_blocks"] < values["blocks"]
             and 0 < values["free_inodes"] < values["inodes"])
    values["used_bytes"] = (values["blocks"] - values["free_blocks"]) * values["block_size"]
    return values
