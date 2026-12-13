"""Check the actual sealed ext4 trees through read-only stock debugfs."""

import hashlib
import io
from pathlib import PurePosixPath
import stat
import tarfile

if __package__:
    from . import account_images, base_stage
else:
    import account_images
    import base_stage


def _require(condition):
    if not condition:
        raise ValueError("paired image readback refused")


def _file(mode, data):
    return stat.S_IFREG | mode, len(data), hashlib.sha256(data).hexdigest()


_DIRECTORY = (stat.S_IFDIR | 0o755, None, None)


def _overlay(data):
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            _require(member.name not in entries and member.uid == member.gid == 0)
            if member.isdir():
                _require(member.mode == 0o755)
                entries[member.name] = _DIRECTORY
            else:
                _require(member.isreg() and member.size > 0)
                entries[member.name] = _file(member.mode, archive.extractfile(member).read())
    return entries


def _base(entries):
    # Reconstruct from the checkout lock and original account/unit inputs,
    # independently of the package extraction, root tar and formatter result.
    expected = _overlay(account_images.base_overlay())
    for _, _, group in base_stage.PACKAGES.values():
        for name, (_, length, digest) in group.items():
            _require(name not in expected)
            expected[name] = stat.S_IFREG | base_stage._mode(name), length, digest
    for name, data in (base_stage._CONFIG | entries).items():
        _require(name not in expected)
        expected[name] = _file(base_stage._mode(name), data)
    for name in (*base_stage._DIRECTORIES, *expected):
        path = PurePosixPath(name)
        for parent in path.parents:
            if parent != PurePosixPath("."):
                _require(expected.setdefault(str(parent), _DIRECTORY) == _DIRECTORY)
        if name in base_stage._DIRECTORIES:
            _require(expected.setdefault(name, _DIRECTORY) == _DIRECTORY)
    # guest_roles::drive opens this exact directory on the read-only root.
    # Require it even if the builder's own inventory drops the leaf.
    _require(expected.get("work/arxcovo") == _DIRECTORY)
    return expected


def _listing(output):
    # debugfs ls -p emits /inode/mode/uid/gid/name/size/ (empty directory size).
    result = {}
    for line in output.decode("ascii").splitlines():
        if not line:
            continue
        start, inode, mode, uid, gid, name, size, end = line.split("/")
        _require(not start and not end and name and name not in result
                 and int(inode) > 0 and uid == gid == "0")
        result[name] = int(mode, 8), int(size) if size else None
    for dot in (".", ".."):
        _require(result.pop(dot, None) == _DIRECTORY[:2])
    return result


def _tree(read, expected):
    # Also reject extra account sources, competing unit definitions/drop-ins,
    # links and unexpected permissions. Only checkout-controlled names reach -R.
    directories = {"": {"lost+found": (stat.S_IFDIR | 0o700, None)}}
    for name, (mode, size, _) in expected.items():
        parent, _, leaf = name.rpartition("/")
        directories.setdefault(parent, {})[leaf] = mode, size
        if stat.S_ISDIR(mode):
            directories.setdefault(name, {})
    for directory, children in directories.items():
        _require(_listing(read("ls -p /" + directory)) == children)
    for name, (_, size, digest) in expected.items():
        if digest is not None:
            data = read("cat /" + name)
            _require(len(data) == size and hashlib.sha256(data).hexdigest() == digest)


def verify(read, base, control, changed, entries):
    _tree(lambda command: read(base, command), _base(entries))
    for altered, blob in enumerate((control, changed)):
        expected = _overlay(account_images._userdb_tar(changed=bool(altered)))
        _require(len(expected) == 18)  # Name and UID records for 9 fixed users.
        _tree(lambda command: read(blob, command), expected)
