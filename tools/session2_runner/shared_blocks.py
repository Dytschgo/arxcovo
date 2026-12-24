"""Shared card text: the blocks that root cards must carry byte for byte.

PROPOSED, NOT APPROVED (ADR 0093, amendment of 2026-12-24).

`lint_cards.py` refuses a card whose copy of a block differs from the text here,
that defines one of these functions itself, or that carries a block and never
calls it. `render_grant.py` puts the same texts into the grant's own cards. To
print one for pasting: `python3 -I -B lint_cards.py --print-block NAME`.

Everything here is **unverified on real hardware**.
"""

# Rule 3: the one way a Path A card reads an owner file.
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

# Rule 6: the one way a card accepts a list of verdict lines (Python).
REQUIRE_ALL = r'''def require_all(text, names):
    """Accept only the exact text: one `pass NAME` line per name, in this order,
    each ending in a newline, and nothing before, between or after. So empty,
    cut-off, framed, reordered, repeated and unknown lines all refuse."""
    names = list(names)
    if not names or len(set(names)) != len(names):
        raise SystemExit("refuse require_all:list")
    if text != "".join("pass %s\n" % name for name in names):
        raise SystemExit("refuse require_all:text")
'''

# Rule 9: measure and compare go over the same list with the same functions.
MEASURED_FIELDS = r"""measure_all() {
  # Prints NAME=VALUE for every name in MEASURED_FIELDS, from measure_NAME.
  local name value
  [ "${#MEASURED_FIELDS[@]}" -gt 0 ] || { echo 'refuse measure_all:empty'; return 70; }
  for name in "${MEASURED_FIELDS[@]}"; do
    value=$("measure_$name") || { echo "refuse measure_all:$name"; return 70; }
    [[ $value =~ ^[A-Za-z0-9/._:=,+-]+$ ]] || { echo "refuse measure_all:value:$name"; return 70; }
    printf '%s=%s\n' "$name" "$value"
  done
}
compare_all() {
  # Measures again and requires exactly the text in EXPECTED_FIELDS.
  local now
  now=$(measure_all) || { printf '%s\n' "$now"; return 70; }
  [ "$now" = "$EXPECTED_FIELDS" ] || { printf '%s\nrefuse compare_all:changed\n' "$now"; return 70; }
  echo "pass compare_all fields=${#MEASURED_FIELDS[@]}"
}
"""

# Rule 11: same boot first, then both clocks.
CHECK_CLOCK = r"""check_clock() {
  # check_clock BOOT_UUID ISSUED_UTC ISSUED_BOOTTIME MAX_SECONDS
  local boot wall up value
  for value in "$2" "$3" "$4"; do
    [[ $value =~ ^[1-9][0-9]{0,9}$ ]] || { echo 'refuse check_clock:usage'; return 70; }
  done
  boot=$(cat /proc/sys/kernel/random/boot_id) || boot=
  [ -n "$1" ] && [ "$boot" = "$1" ] || { echo 'refuse check_clock:boot'; return 70; }
  wall=$(date -u +%s) || wall=
  up=$(cut -d. -f1 /proc/uptime) || up=
  [[ $wall =~ ^[1-9][0-9]*$ && $up =~ ^[0-9]+$ ]] || { echo 'refuse check_clock:clock'; return 70; }
  if (( wall < $2 || up < $3 )); then echo 'refuse check_clock:before_issue'; return 70; fi
  if (( wall - $2 > $4 || up - $3 > $4 )); then echo 'refuse check_clock:deadline'; return 70; fi
  echo 'pass check_clock'
}
"""

# Rule 13: a card that starts services leaves them off at boot.
REQUIRE_NOT_ENABLED = r"""require_not_enabled() {
  # require_not_enabled UNIT...: none of these units starts at boot.
  local unit state
  [ "$#" -gt 0 ] || { echo 'refuse require_not_enabled:usage'; return 70; }
  for unit in "$@"; do
    state=$(systemctl show "$unit" -p UnitFileState --value) || state=unreadable
    case $state in
      disabled|static) echo "pass not_enabled:$unit" ;;
      *) echo "refuse not_enabled:$unit:$state"; return 70 ;;
    esac
  done
}
"""

# Rule 14: 250 GiB before the volumes exist, 100 GiB after.
REQUIRE_FREE_GIB = r"""require_free_gib() {
  # require_free_gib GIB: free space where /srv is.
  local free
  free=$(df -B1 --output=avail /srv | tail -n 1 | tr -d ' ') || free=
  if ! [[ $free =~ ^[0-9]+$ ]] || (( free < $1 << 30 )); then
    echo "refuse require_free_gib:$1"
    return 70
  fi
  echo "pass require_free_gib:$1"
}
"""

# Rule 15: stop, revoke, teardown and recovery cards log this and go on.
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

# Rule 16: one temporary-directory pattern that fits every card name.
CARD_TEMP = r"""card_temp() {
  # card_temp CARD_ID: makes a private directory and sets card_temp_dir.
  [[ $1 =~ ^S6-[A-Za-z0-9-]{1,63}$ ]] || return 70
  card_temp_dir=$(mktemp -d "/run/arx-$1.XXXXXXXXXX") || return 70
  card_temp_id=$(stat -c '%d:%i:%u:%a' -- "$card_temp_dir")
}
card_temp_clean() {
  # Removes only the directory card_temp made: same name shape, same inode.
  [ -n "${card_temp_dir-}" ] || return 0
  local name=${card_temp_dir#/run/}
  [ "$name" != "$card_temp_dir" ] || return 74
  [[ $name =~ ^arx-S6-[A-Za-z0-9-]{1,63}\.[A-Za-z0-9]{10}$ ]] || return 74
  [ "$(stat -c '%d:%i:%u:%a' -- "$card_temp_dir")" = "$card_temp_id" ] || return 74
  find "$card_temp_dir" -xdev -mindepth 1 -maxdepth 1 -type f -delete && rmdir -- "$card_temp_dir"
}
"""

# Rule 2: the only way a card takes the test directory back from the owner login.
DETACH_TEST_VOLUME = r"""detach_test_volume() {
  # detach_test_volume LOOP MAJOR:MINOR UUID VIEW_ID VOLUME_ID NAME=INODE:UID:GID:MODE...
  # Call it once nothing of ours runs. It unmounts the quota view and then the test
  # volume from the host, proves that no copy of the file system is alive, mounts it
  # where only this process sees it, makes its top directory root-only, compares its
  # content with NAME=..., and unmounts it. The loop device stays attached.
  # Nothing is forced, detached lazily or deleted. A refusal before the audit is a
  # hold: end what still uses the volume, then run S6-10-stop-recovery. It can run
  # again from each state it leaves, and after a reboot.
  /usr/bin/python3 -I -B -c '
import ctypes, errno, fcntl, os, re, stat, sys, time

TARGETS = ("/srv/quota-view", "/srv/test")
AUDIT = ("/run/arxcovo-take-back", "/run/arxcovo-take-back/volume")
NOFOLLOW, WAIT_SECONDS, ROOT_INODE = 8, 10, 2
PLAIN_FLAGS = 0x81000  # extents and index, which ext4 sets by itself
FORMS = ("[^.]*", "[0-9]{1,4}:[0-9]{1,7}",
         "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "[1-9][0-9]{0,9}", "[1-9][0-9]{0,9}")
ENTRY = "([a-z+-]{1,64})=([0-9]{1,10}:[0-9]{1,10}:[0-9]{1,10}:[0-7]{1,4})"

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
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & forbidden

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

def holders(device):
    # For the message only. It reads the text of links and follows none.
    here, shown = os.readlink("/proc/self/ns/mnt"), 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        base = "/proc/" + pid
        try:
            links = ["%s/cwd" % base, "%s/root" % base]
            links += ["%s/fd/%s" % (base, name) for name in os.listdir("%s/fd" % base)]
            held = any(on_target(os.readlink(link)) for link in links)
            if not held and os.readlink("%s/ns/mnt" % base) != here:
                with open("%s/mountinfo" % base, "rb") as table:
                    held = any(row.split(b" ")[2:3] == [device.encode()] for row in table)
        except OSError:
            continue
        if held:
            log("possible holder pid=" + pid)
            shown += 1
            if shown == 20:
                return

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
    if len(argv) < 6 or not all(map(re.fullmatch, FORMS, argv)):
        refuse("usage")
    loop, device, uuid, view, volume = argv[:5]
    if not loop.startswith("/dev/loop") or not re.fullmatch("[0-9]{1,4}", loop[9:]):
        refuse("usage")
    pairs = [re.fullmatch(ENTRY, item) for item in argv[5:]]
    if not all(pairs) or len({pair[1] for pair in pairs}) != len(pairs):
        refuse("usage")
    expected = {pair[1]: pair[2] for pair in pairs}
    ids = dict(zip(TARGETS, (view, volume)))
    if os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"):
        refuse("not_the_host_namespace")
    if not all(root_only(path, 0o022) for path in ("/", "/srv")):
        refuse("parent")
    found = survey(device, ids)
    if not found and not os.path.exists("/sys/dev/block/%s/loop/backing_file" % device):
        print("pass detach_test_volume volume=not_attached audit=none")
        return
    check_device(loop, device, uuid)
    for target in TARGETS:
        if target in found:
            code = call("umount2", target.encode(), NOFOLLOW)
            if code == errno.EBUSY:
                holders(device)
                refuse("busy:%s is still in use; nothing was forced" % target)
            if code:
                refuse("umount:%s:%s" % (target, errno.errorcode.get(code, code)))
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
    if wrong:
        refuse("audit:%d findings; the volume is detached and root-only" % len(wrong))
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
    "require_all": REQUIRE_ALL,
    "measured_fields": MEASURED_FIELDS,
    "check_clock": CHECK_CLOCK,
    "require_not_enabled": REQUIRE_NOT_ENABLED,
    "require_free_gib": REQUIRE_FREE_GIB,
    "log_capacity": LOG_CAPACITY,
    "card_temp": CARD_TEMP,
}


def framed(name):
    """The block between the marker lines a card must carry around it."""
    return f"# BEGIN shared:{name}\n{SHARED_BLOCKS[name]}# END shared:{name}\n"
