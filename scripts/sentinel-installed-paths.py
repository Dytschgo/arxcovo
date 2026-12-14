"""Fixed Linux owner observations only. Never qualify the installation or TEST."""
from contextlib import ExitStack
import json
import os
import re
import stat
import sys
from typing import NamedTuple


class Target(NamedTuple):
    label: str
    kind: int = stat.S_IFDIR
    mode: int | None = None


# Parent before child. Stop at the private directories. See service/layout.rs,
# owner_unix.rs, local_unix.rs, packaging/linux/test-private/actors.md and
# linux_storage/native/installed/custody/helper/responder.rs.
TARGETS = {
    "/": Target("root"),
    "/run": Target("run"),
    "/run/arxcovo": Target("runtime", mode=0o755),
    "/run/arxcovo/arxd.sock": Target("client_socket", stat.S_IFSOCK, 0o600),
    "/run/arxcovo/installed": Target("installed_directory", mode=0o755),
    "/run/arxcovo/writer-manager.v1.json": Target("writer_manifest", stat.S_IFREG, 0o400),
    "/etc": Target("etc"),
    "/etc/arxcovo": Target("configuration_directory", mode=0o700),
    "/etc/systemd": Target("systemd"),
    "/etc/systemd/system": Target("system_units"),
    "/etc/systemd/system/arxd.service": Target("unit", stat.S_IFREG, 0o644),
    "/etc/systemd/system/arxd.service.d": Target("dropin_directory"),
    "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf":
        Target("dropin", stat.S_IFREG, 0o644),
    # ADR 0101 D2-2: the account lookup unit and its static account policy.
    "/etc/systemd/system/arx-lookup.service": Target("lookup_unit", stat.S_IFREG, 0o644),
    "/etc/sysusers.d": Target("sysusers_directory"),
    "/etc/sysusers.d/arx-lookup.conf": Target("lookup_sysusers", stat.S_IFREG, 0o644),
    "/var": Target("var"),
    "/var/lib": Target("var_lib"),
    "/var/lib/arxcovo": Target("state_directory", mode=0o700),
    "/usr": Target("usr"),
    "/usr/local": Target("local"),
    "/usr/local/libexec": Target("libexec"),
    "/usr/local/libexec/arxcovo": Target("binary_directory"),
    "/usr/local/libexec/arxcovo/arxd": Target("daemon", stat.S_IFREG, 0o755),
    # The matched D2-2 release set (scripts/build-linux-release.py).
    "/usr/local/libexec/arxcovo/arxcovo-b1": Target("launcher", stat.S_IFREG, 0o755),
    "/usr/local/libexec/arxcovo/arx-lookup": Target("lookup", stat.S_IFREG, 0o755),
    "/usr/local/libexec/arxcovo/release.sha256": Target("release_manifest", stat.S_IFREG, 0o644),
}

MAX_BYTES = 1024 * 1024
MAX_ROWS = 8192
LOCAL_TYPES = {b"btrfs", b"tmpfs", b"ext4", b"xfs"}
# Linux prints MAJOR and MINOR of a 32-bit kernel dev_t with %u.
DEVICE = re.compile(rb"(0|[1-9][0-9]{0,6}):(0|[1-9][0-9]{0,6})")
MAX_MAJOR, MAX_MINOR = (1 << 12) - 1, (1 << 20) - 1


class Mount(NamedTuple):
    number: bytes
    parent: bytes
    filesystem: bytes
    access: str
    # A bind mount or subvolume such as Btrfs /@ is reported, not refused.
    # Only the boolean leaves the collector, never the private root name.
    root_is_slash: bool
    device: tuple[int, int]


def read_mountinfo():
    with open("/proc/self/mountinfo", "rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if (len(data) > MAX_BYTES or not data.endswith(b"\n")
            or data.count(b"\n") > MAX_ROWS or b"\0" in data):
        raise ValueError
    return data


def access_mode(options):
    flags = options.split(b",")
    if flags.count(b"ro") + flags.count(b"rw") != 1 or b"" in flags:
        raise ValueError
    return "ro" if b"ro" in flags else "rw"


def parse_device(field):
    matched = DEVICE.fullmatch(field)
    if not matched:
        raise ValueError
    major, minor = int(matched[1]), int(matched[2])
    if major > MAX_MAJOR or minor > MAX_MINOR:
        raise ValueError
    return major, minor


def parse_mounts(data):
    """Keep only exact component boundaries in the fixed tree, in any row order."""
    mounts = {}
    seen = set()
    for row in data[:-1].split(b"\n"):
        fields = row.split(b" ")
        if (len(fields) < 10 or fields[-4] != b"-" or b"" in fields
                or b"-" in fields[6:-4]):
            raise ValueError
        number, parent, device, root, point, options = fields[:6]
        if (not re.fullmatch(rb"[1-9][0-9]*", number) or number in seen
                or not re.fullmatch(rb"[1-9][0-9]*", parent)
                or not root.startswith(b"/") or not point.startswith(b"/")
                or (point != b"/" and re.search(rb"/(?:\.{0,2})(?:/|$)", point))
                or re.search(rb"\\(?!040|011|012|134)", point)):
            raise ValueError
        device = parse_device(device)
        seen.add(number)
        # Kernel escapes for whitespace and backslash cannot occur in our names.
        if not point.isascii():
            continue
        path = point.decode("ascii")
        if path not in TARGETS:
            continue
        flags = access_mode(options), access_mode(fields[-1])
        mode = "ro" if "ro" in flags else "rw"
        # A stacked mount cannot be resolved from pathname length or row order.
        mounts[path] = None if path in mounts else Mount(
            number, parent, fields[-3], mode, root == b"/", device)
    return mounts


def device_match(mount, info):
    # Btrfs stat reports a per-subvolume anonymous device that can differ from
    # the superblock device in mountinfo, so it is never claimed as verified.
    if mount.filesystem == b"btrfs":
        return "btrfs_subvolume_uncompared"
    observed = os.major(info.st_dev), os.minor(info.st_dev)
    return "matched" if observed == mount.device else "mismatch"


def mismatch(target, info, uid):
    if stat.S_IFMT(info.st_mode) != target.kind:
        return "wrong_type"
    expected_uid = uid if target.kind == stat.S_IFSOCK else 0
    if info.st_uid != expected_uid or info.st_gid != 0:
        return "wrong_owner"
    bits = stat.S_IMODE(info.st_mode)
    if bits & 0o7022 or (target.mode is not None and bits != target.mode):
        return "wrong_mode"
    # ordinary::publish_in keeps the activation's private pin linked to
    # the published socket. The count alone cannot authenticate that pin.
    expected_links = 2 if target.kind == stat.S_IFSOCK else 1
    if info.st_nlink < 1 or (target.kind != stat.S_IFDIR and info.st_nlink != expected_links):
        return "wrong_links"
    return None


def observe(mounts, uid):
    results = {}
    directories = {}
    with ExitStack() as held:
        for path, target in TARGETS.items():
            result = {"observation": "unobserved", "metadata": "unknown"}
            results[target.label] = result
            parent, _, name = path.rpartition("/")
            parent = parent or "/"
            if path == "/":
                parent_fd, covering, name = None, None, "/"
            elif parent in directories:
                parent_fd, covering = directories[parent]
            else:
                continue

            # Every intermediate component is itself a target. Inherit only
            # from the verified immediate parent when no closer mount exists.
            if path in mounts:
                mounted = mounts[path]
                if mounted is None or (covering and mounted.parent != mounts[covering].number):
                    result["observation"] = "ambiguous_mount"
                    continue
                covering = path
            if not covering:
                result["observation"] = "unknown_mount"
                continue
            mount = mounts[covering]
            if mount.filesystem not in LOCAL_TYPES:
                result["observation"] = "unsupported_mount"
                continue

            try:
                if target.kind == stat.S_IFDIR:
                    # O_PATH | O_NOFOLLOW pins a symlink itself. Reject it via
                    # fstat before any search or descriptor-relative descent.
                    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=parent_fd)
                    held.callback(os.close, fd)
                else:
                    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                result.update(observation="missing", metadata="refuse")
                continue
            except PermissionError:
                result["observation"] = "inaccessible"
                continue
            except OSError:
                result["observation"] = "lookup_error"
                continue

            if target.kind == stat.S_IFDIR:
                try:
                    info = os.fstat(fd)
                except OSError:
                    result["observation"] = "stat_error"
                    continue
            result.update(mount=TARGETS[covering].label,
                          filesystem=mount.filesystem.decode("ascii"), access=mount.access,
                          mount_root_is_slash=mount.root_is_slash,
                          device_match=device_match(mount, info))
            if result["device_match"] == "mismatch":
                # The table does not describe this object. Do not descend.
                result["observation"] = "device_mismatch"
                continue
            reason = mismatch(target, info, uid)
            if reason:
                result.update(observation=reason, metadata="refuse")
                continue
            result.update(observation="observed", metadata="pass")
            if target.kind == stat.S_IFDIR:
                # Btrfs can report one link. Leave role-specific custody checks
                # to the installed receipt, even if this login can search.
                result["links"] = "one" if info.st_nlink == 1 else "multiple"
                if os.access(".", os.X_OK, dir_fd=fd):
                    result["search"] = "allowed"
                    directories[path] = fd, covering
                else:
                    result["search"] = "inaccessible"
    return results


def main():
    if len(sys.argv) != 1 or sys.platform != "linux":
        print("collector=refuse")
        return 2
    real, effective, saved = os.getresuid()
    if not real or real != effective or real != saved:
        print("collector=refuse")
        return 2
    try:
        snapshot = read_mountinfo()
        results = observe(parse_mounts(snapshot), real)
        if snapshot != read_mountinfo():
            raise ValueError
    except (OSError, ValueError, NotImplementedError):
        print("collector=unknown")
        return 1

    print(json.dumps({"paths": results, "approved_mount_match": "unknown",
                      "protected_stage_and_storage_checks": "unknown",
                      "installed_candidate_receipt": "unknown",
                      "preflight_disposition": "unknown"}, sort_keys=True))
    return int(any(row["metadata"] != "pass" for row in results.values()))


if __name__ == "__main__":
    sys.exit(main())
