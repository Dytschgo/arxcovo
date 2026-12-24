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

SHARED_BLOCKS = {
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
