"""Shared card text: blocks that root cards carry byte for byte (ADR 0093,
amendment of 2026-12-24).

`render_grant.py` puts `take_owner_file` and `log_capacity` into the grant's own
cards; `plan_schema.py` pins `detach_test_volume` by digest. To print one for
pasting: `python3 -I -B shared_blocks.py NAME`.
"""

import sys

# The one way a Path A card reads an owner file.
TAKE_OWNER_FILE = r"""take_owner_file() {
  # take_owner_file SRC DEST MAX_BYTES SHA256 MODE
  # Copies one owner file into root custody, hashes the copy and only then gives
  # it MODE. SRC is opened one component at a time, never through a link and
  # never blocking; it must be one regular file with one link and at most
  # MAX_BYTES. DEST must not exist and its directory must be writable by root
  # alone. On a refusal DEST is removed. Use only the copy afterwards.
  /usr/bin/python3 -I -B -c '
import hashlib, os, stat, sys

def refuse(why):
    sys.exit("refuse take_owner_file:" + why)

def parent(path):
    parts = path.split("/")
    if parts[0] or len(parts) < 2 or any(p in ("", ".", "..") for p in parts[1:]):
        refuse("path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for part in parts[1:-1]:
        up, fd = fd, os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        os.close(up)
    return fd, parts[-1]

def chunks(fd):
    while True:
        data = os.read(fd, 1 << 20)
        if not data:
            return
        yield data

if len(sys.argv) != 6:
    refuse("usage")
src, dest, limit, want, mode = sys.argv[1:]
try:
    limit, mode = int(limit), int(mode, 8)
    where, name = parent(src)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=where)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= limit:
        refuse("custody")
    root, leaf = parent(dest)
    st = os.fstat(root)
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        refuse("destination")
    out = os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root)
except (OSError, ValueError) as exc:
    refuse(type(exc).__name__)
done = False
try:
    total = 0
    for data in chunks(fd):
        total += len(data)
        if total > limit:
            refuse("size")
        view = memoryview(data)
        while view:
            view = view[os.write(out, view):]
    os.fsync(out)
    os.lseek(out, 0, os.SEEK_SET)
    copy = hashlib.sha256()
    for data in chunks(out):
        copy.update(data)
    if copy.hexdigest() != want:
        refuse("digest")
    os.fchmod(out, mode)
    os.fsync(root)
    done = True
except OSError as exc:
    refuse(type(exc).__name__)
finally:
    if not done:
        os.unlink(leaf, dir_fd=root)
' "$@"
}
"""

# Stop, revoke, teardown and recovery cards log this and go on.
LOG_CAPACITY = r"""log_capacity() {
  # Logs memory, space and link state. Never refuses, whatever it finds.
  {
    grep -E '^(MemAvailable|SwapFree):' /proc/meminfo | sed 's|^|log |'
    df -B1 --output=target,avail /run /var/lib /srv | sed 's|^|log |'
    echo "log links_up=$(cat /sys/class/net/*/operstate | grep -c -x up)"
  } 2>/dev/null || true
  return 0
}
"""

# The only way a card takes the test directory back from the owner login.
DETACH_TEST_VOLUME = r"""detach_test_volume() {
  # detach_test_volume MODE LOOP MAJOR:MINOR UUID VIEW_ID VOLUME_ID NAME=INODE:UID:GID:MODE...
  # Call it once nothing of ours runs. It unmounts the quota view and then the test
  # volume from the host, proves that no copy of the file system is alive, mounts it
  # where only this process sees it, makes its top directory root-only, compares its
  # content with NAME=..., and unmounts it. The loop device stays attached.
  # Nothing is forced, detached lazily or deleted. An ID of 0 says that this mount
  # must not exist. The end states, and which card ends each, are in ADR 0093.
  # MODE strict: succeeds only with a clean audit. For S6-10-close, and for
  # S6-05-reattach before it mounts anything.
  # MODE report: for S6-10-stop-recovery. Also succeeds, with a `done` line and
  # never `pass`, when the volume is detached and root-only with findings, or is
  # not attached at all and so was not audited.
  /usr/bin/python3 -I -B -c '
import ctypes, errno, fcntl, os, re, stat, sys, time

TARGETS = ("/srv/quota-view", "/srv/test")
AUDIT = ("/run/arxcovo-take-back", "/run/arxcovo-take-back/volume")
NOFOLLOW, WAIT_SECONDS, ROOT_INODE = 8, 10, 2
PLAIN_FLAGS = 0x81000  # extents and index, which ext4 sets by itself
FORMS = ("strict|report", "[^.]*", "[0-9]{1,4}:[0-9]{1,7}",
         "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "0|[1-9][0-9]{0,9}", "0|[1-9][0-9]{0,9}")
# The mode as `stat -c %a` prints it: no leading zero, which would never match.
ENTRY = "([A-Za-z0-9_+-]{1,64})=([0-9]{1,10}:[0-9]{1,10}:[0-9]{1,10}:(?:0|[1-7][0-7]{0,3}))"

def refuse(why):
    sys.exit("refuse detach_test_volume:" + why)

def log(text):
    print("log detach_test_volume:" + text, flush=True)

def call(name, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    return ctypes.get_errno() if getattr(libc, name)(*args) else 0

def on_target(path):
    return (path + "/").startswith(tuple(target + "/" for target in TARGETS))

def survey(device, ids):
    # Reads the mount table only: a file system the owner login put on top could
    # make any look at the path itself hang. Only a newline and a space separate.
    with open("/proc/self/mountinfo", "rb") as table:
        rows = table.read().decode("utf-8", "surrogateescape").split("\n")
    found = set()
    for row in filter(None, rows):
        left, _, right = row.partition(" - ")
        number, _, where, root, point = left.split(" ")[:5]
        if where != device and not on_target(point):
            continue
        facts = (number, where, root, right.split(" ")[0])
        if point in found or facts != (ids.get(point), device, "/", "ext4"):
            refuse("mounts:unexpected mount %s at %s" % (number, ascii(point)[:80]))
        found.add(point)
    return found

def root_only(path, forbidden):
    st = os.lstat(path)
    return (stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and st.st_gid == 0
            and not st.st_mode & forbidden)

def check_device(loop, device, uuid):
    fd = os.open(loop, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISBLK(st.st_mode)
                or "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev)) != device
                or os.pread(fd, 2, 1080).hex() != "53ef"
                or os.pread(fd, 16, 1128).hex() != uuid.replace("-", "")):
            refuse("device")
    finally:
        os.close(fd)

def link(path):
    try:
        return os.readlink(path)
    except OSError:  # it ended or closed the file meanwhile
        return ""

def holders(device):
    # For the message only. It reads the text of links and follows none.
    here, shown = link("/proc/self/ns/mnt"), 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        base = "/proc/" + pid
        try:
            names = os.listdir("%s/fd" % base)
            held = any(on_target(link("%s/%s" % (base, name)))
                       for name in ["cwd", "root"] + ["fd/" + name for name in names])
            if not held and link("%s/ns/mnt" % base) != here:
                with open("%s/mountinfo" % base, "rb") as table:
                    held = any(row.split(b" ")[2:3] == [device.encode()] for row in table)
        except OSError:
            continue
        if held:
            log("possible holder pid=" + pid)
            shown += 1
            if shown == 20:
                return

def unmount(target, device, ids):
    # Looks before each attempt, so whatever appears on top is refused, not unmounted
    # and mistaken for the volume. A short-lived user gets WAIT_SECONDS to go.
    end = time.monotonic() + WAIT_SECONDS
    while target in survey(device, ids):
        code = call("umount2", target.encode(), NOFOLLOW)
        if not code:
            return  # what is mounted there now came later: main refuses it
        if code != errno.EBUSY:
            refuse("umount:%s:%s" % (target, errno.errorcode.get(code, code)))
        if time.monotonic() >= end:
            holders(device)
            refuse("busy:%s is still in use; nothing was forced" % target)
        time.sleep(0.2)

def released(loop):
    # An exclusive open of the device fails while its file system is alive anywhere:
    # in another mount namespace, or behind an open file with no mount at all.
    end = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            os.close(os.open(loop, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC))
            return True
        except OSError as exc:
            if exc.errno != errno.EBUSY:
                raise
        if time.monotonic() >= end:
            return False
        time.sleep(0.2)

def extras(fd):
    # What chown and chmod leave behind: access lists, attributes and inode flags.
    flags = bytearray(8)
    fcntl.ioctl(fd, 0x80086601, flags)
    odd = int.from_bytes(flags[:4], "little") & ~PLAIN_FLAGS
    return ["attribute " + ascii(name)[:80] for name in os.listxattr(fd)] + (
        ["flags 0x%x" % odd] if odd else [])

def audit(top, expected):
    # Returns what is wrong. Opens only the expected names, never through a link.
    options = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    wrong, left, planted = [], dict(expected), 0
    root = os.open(top, options)
    try:
        st = os.fstat(root)
        if st.st_ino != ROOT_INODE:
            refuse("audit_root")
        os.fchown(root, 0, 0)
        os.fchmod(root, 0o700)
        wrong += ["top: " + what for what in extras(root)]
        with os.scandir(root) as entries:
            for entry in entries:
                want = left.pop(entry.name, None)
                if want is None:
                    planted += 1
                    if planted <= 20:
                        wrong.append("planted " + ascii(entry.name)[:80])
                    if planted == 1000:
                        break
                    continue
                try:
                    fd = os.open(entry.name, options, dir_fd=root)
                except OSError:
                    wrong.append(entry.name + ": not a directory")
                    continue
                try:
                    now = os.fstat(fd)
                    have = "%d:%d:%d:%o" % (now.st_ino, now.st_uid, now.st_gid,
                                            stat.S_IMODE(now.st_mode))
                    if have != want or now.st_dev != st.st_dev:
                        wrong.append("%s: is %s, not %s" % (entry.name, have, want))
                    wrong += ["%s: %s" % (entry.name, what) for what in extras(fd)]
                    with os.scandir(fd) as inside:
                        if next(inside, None) is not None:
                            wrong.append(entry.name + ": not empty")
                finally:
                    os.close(fd)
    finally:
        os.close(root)
    if planted > 20:
        wrong.append("planted %d names or more" % planted)
    if planted < 1000:
        wrong += [name + ": missing" for name in left]
    return wrong

def main(argv):
    if len(argv) < 7 or not all(map(re.fullmatch, FORMS, argv)):
        refuse("usage")
    mode, loop, device, uuid, view, volume = argv[:6]
    if not loop.startswith("/dev/loop") or not re.fullmatch("[0-9]{1,4}", loop[9:]):
        refuse("usage")
    pairs = [re.fullmatch(ENTRY, item) for item in argv[6:]]
    if not all(pairs) or len({pair[1] for pair in pairs}) != len(pairs):
        refuse("usage")
    expected = {pair[1]: pair[2] for pair in pairs}
    ids = dict(zip(TARGETS, (view, volume)))
    if os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"):
        refuse("not_the_host_namespace")
    if not all(root_only(path, 0o022) for path in ("/", "/srv", "/run")):
        refuse("parent")
    found = survey(device, ids)
    if not found and not os.path.exists("/sys/dev/block/%s/loop/backing_file" % device):
        if mode == "strict":
            refuse("not_attached:nothing was audited; S6-05-reattach does that before it mounts")
        print("done detach_test_volume volume=not_attached audit=none")
        return
    check_device(loop, device, uuid)
    for target in TARGETS:
        unmount(target, device, ids)
    if survey(device, ids):
        refuse("mounted_again")
    if not all(root_only(path, 0o077) for path in TARGETS):
        refuse("mount_point")
    if not released(loop):
        holders(device)
        refuse("still_in_use:a program keeps a copy of the volume alive")
    # From here on only this process and root see the volume. If it dies, the
    # kernel drops the mount with its namespace.
    if (call("unshare", 0x20000)
            or call("mount", None, b"/", None, ctypes.c_ulong(0x44000), None)):
        refuse("namespace")
    for path in AUDIT:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        if not root_only(path, 0o077):
            refuse("audit_directory")
    if call("mount", loop.encode(), AUDIT[1].encode(), b"ext4", ctypes.c_ulong(14),
            b"nodiscard,grpquota"):
        refuse("audit_mount")
    wrong = audit(AUDIT[1], expected)
    if call("umount2", AUDIT[1].encode(), NOFOLLOW):
        refuse("audit_umount")
    for path in reversed(AUDIT):
        os.rmdir(path)
    if not released(loop):
        refuse("still_in_use:after the audit")
    for what in wrong:
        log("found " + what)
    if wrong and mode == "strict":
        refuse("audit:%d findings; the volume is detached and root-only" % len(wrong))
    if wrong:
        print("done detach_test_volume volume=detached audit=findings:%d" % len(wrong))
        return
    print("pass detach_test_volume volume=detached audit=clean")

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except OSError as exc:
        refuse("%s:%s" % (type(exc).__name__, errno.errorcode.get(exc.errno, exc.errno)))
' "$@"
}
"""

SHARED_BLOCKS = {
    "detach_test_volume": DETACH_TEST_VOLUME,
    "take_owner_file": TAKE_OWNER_FILE,
    "log_capacity": LOG_CAPACITY,
}


def framed(name):
    """The block between the marker lines a card must carry around it."""
    return f"# BEGIN shared:{name}\n{SHARED_BLOCKS[name]}# END shared:{name}\n"


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in SHARED_BLOCKS:
        sys.exit(f"usage: shared_blocks.py {'|'.join(SHARED_BLOCKS)}")
    sys.stdout.buffer.write(framed(sys.argv[1]).encode("ascii"))
