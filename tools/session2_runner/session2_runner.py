#!/usr/bin/python3
"""Session 2 scoped root runner (ADR 0093 amendments 2026-12-21 and 2026-12-24).

The pinned C wrapper (`runner_wrapper.c`) verifies this file and the plan by
SHA-256 on open descriptors and executes it as
`python3 -I -B /proc/self/fd/<n> next|revoke` with the plan on the descriptor
named by `ARXCOVO_SESSION2_PLAN_FD`. The expiry timer and boot cleanup units run
it directly as root with `--timer-expire` or `--boot-cleanup`.

`next` runs exactly one card: `plan.cards[next_index]`, after a check of what the
card's text names (`plan_schema.check_card_text`), a strict line-by-line
comparison of the owner-issued card against its root-owned review copy,
`bash -n` and an unprivileged `--check`. Any refusal, failure, timeout,
expiry or reboot revokes the whole grant. Recovery cards are never in the plan.
Once `next` has finished with the card and released the lock, it copies the
card's log, capped at 1 MiB, to its own stdout in one frame (`output_frame`).
"""

import errno
import hashlib
import json
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX test hosts only
    fcntl = None

import plan_schema as schema  # session2-bundle: plan_schema

EXIT_OK = 0
EXIT_USAGE = 64
EXIT_REFUSED = 70
EXIT_CARD_FAILED = 71
EXIT_TIMEOUT = 72
EXIT_EXPIRED = 73
EXIT_BUSY = 75
EXIT_REVOKE_INCOMPLETE = 76

STATE_SCHEMA = "arxcovo.session2-state.v1"
BASH = "/usr/bin/bash"
VISUDO = "/usr/bin/visudo"
SYSTEMCTL = "/usr/bin/systemctl"
CARD_ENV = {"LC_ALL": "C", "PATH": "/usr/bin"}
CHECK_TIMEOUT_SECONDS = 120
SYNTAX_TIMEOUT_SECONDS = 60
MAX_CHECK_OUTPUT = 1024 * 1024
MAX_CARD_OUTPUT = 1024 * 1024  # the most of a card log `next` copies to its stdout
COPY_SECONDS = 10  # the whole copy, once the lock is released: a stalled reader loses it
NOTE_SECONDS = 2  # one stderr note about the copy
FRAME_PREFIX = b"session2-output-"  # only frame lines the runner writes start with it
FRAME_BEGIN = FRAME_PREFIX + b"begin"
FRAME_END = FRAME_PREFIX + b"end"
ESCAPE = b"\\"  # stuffs a relayed line that starts with FRAME_PREFIX or ESCAPE
KILL_GRACE_SECONDS = 5
# How long the timer waits for a lock whose holder shows no card within its limit.
# `next` and `revoke` need at most about 8 minutes of bounded steps around a card.
LOCK_WAIT_SECONDS = 600
POLL_SECONDS = 0.5
TIMER_UNIT = "step6-session2-revoke.timer"
TIMER_SERVICE = "step6-session2-revoke.service"
BOOT_UNIT = "step6-session2-boot-cleanup.service"
RUNTIME_UNIT_DIR = "/run/systemd/system"
PERSISTENT_UNIT_DIR = "/etc/systemd/system"
BOOT_WANTS_DIR = "/etc/systemd/system/local-fs.target.wants"
SIGTERM = signal.SIGTERM
SIGKILL = getattr(signal, "SIGKILL", 9)  # Windows test hosts lack the name
STATUSES = ("active", "complete", "aborted", "aborted_mid_card", "revoked")


class Refusal(Exception):
    def __init__(self, code, reason):
        super().__init__(reason)
        self.code = code
        self.reason = reason


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def initial_state(plan_sha256, grant_sha256):
    return {
        "schema": STATE_SCHEMA,
        "plan_sha256": plan_sha256,
        "grant_sha256": grant_sha256,
        "status": "active",
        "next_index": 0,
        "expired": False,
        "used_nonces": [],
        "in_flight": None,
        "revoked_event": None,
        "history": [],
    }


def encode_state(state):
    return json.dumps(state, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def decode_state(data, plan, plan_sha256):
    try:
        state = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refusal(EXIT_REFUSED, "state_unreadable") from None
    if not isinstance(state, dict) or set(state) != set(initial_state("", "")):
        raise Refusal(EXIT_REFUSED, "state_keys")
    ok = (state["schema"] == STATE_SCHEMA and state["plan_sha256"] == plan_sha256
          and isinstance(state["grant_sha256"], str) and len(state["grant_sha256"]) == 64
          and all(c in "0123456789abcdef" for c in state["grant_sha256"])
          and state["status"] in STATUSES and type(state["next_index"]) is int
          and 0 <= state["next_index"] <= len(plan.cards) and type(state["expired"]) is bool
          and isinstance(state["used_nonces"], list) and isinstance(state["history"], list)
          and (state["in_flight"] is None or isinstance(state["in_flight"], dict)))
    if not ok:
        raise Refusal(EXIT_REFUSED, "state_invalid")
    return state


def check_verdict(output):
    """Why a card's --check output is not a pass, or None.

    Every line must be `pass NAME` or `unknown NAME`, the last one must be whole
    and at least one must be a `pass`, so empty, cut-off or framed output and
    any other line refuse. `unknown` is what the owner login cannot see; the
    card checks it again as root."""
    if not output.endswith(b"\n"):
        return "check_output_empty_or_cut"
    passed = 0
    for line in output[:-1].split(b"\n"):
        verdict, _, name = line.partition(b" ")
        if verdict == b"refuse":
            return "check_refused"
        if verdict not in (b"pass", b"unknown") or not name.strip():
            return "check_output_unknown_line"
        passed += verdict == b"pass"
    return None if passed else "check_passed_nothing"


def write_all(fd, data):
    """os.write may write less than asked, for example on a nearly full disk."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def sudoers_delta(before, after, grant_name, grant_sha256, grant_revoked):
    """Classify a card's /etc/sudoers.d before/after snapshots.

    Any change refuses, except one: once the grant was revoked during the card
    (`grant_revoked`: a genuinely valid revoke marker, see `marker_valid`), the
    single Session 2 drop-in with the pinned digest may be gone. Every other
    line must still be identical. A directory, symlink or loose file at the
    marker path, or a failed lookup, never excuses the removal.
    """
    if after == before:
        return "unchanged"
    if grant_revoked:
        lines = before.split("\n") if before else []
        grant = [line for line in lines
                 if line.split(" ", 1)[0] == grant_name and line.rsplit(" ", 1)[-1] == grant_sha256]
        if len(grant) == 1 and after == "\n".join(line for line in lines if line != grant[0]):
            return "session2_grant_revoked"
    return "CHANGED"


def grant_in_snapshot(snapshot, grant_name, grant_sha256, owner="0:0"):
    """True when the snapshot holds exactly one entry for the grant: a regular
    file owned by root:root, mode 440, whose digest is the pinned one."""
    lines = [line for line in snapshot.split("\n") if line.split(" ", 1)[0] == grant_name]
    if len(lines) != 1:
        return False
    fields = lines[0].split(" ")
    return (len(fields) == 6 and fields[1] == f"{stat.S_IFREG:o}" and fields[2] == owner
            and fields[3] == "440" and fields[5] == grant_sha256)


def group_status(ops, inflight):
    """Return (verified, live) for the recorded card process group.

    Verified: the leader still has its recorded start time and process group,
    or the leader is gone while members of its group remain (the kernel never
    reuses a PID that is still some group's ID). Live: non-zombie members.
    """
    pid, pgid, start = (inflight.get(key) for key in
                        ("child_pid", "child_pgid", "child_starttime_ticks"))
    if pid is None:
        return False, []  # not started, or not yet on record
    if not all(type(v) is int and v > 0 for v in (pid, pgid, start)):
        raise Refusal(EXIT_REVOKE_INCOMPLETE, "in_flight_record")
    st = ops.proc_stat(pid)
    if st is not None and (st[1] != pgid or st[2] != start):
        return False, []
    members = ops.group_members(pgid)
    if st is None and not members:
        return False, []
    return True, [member for member in members if member[1] != "Z"]


def terminate_verified_group(ops, inflight):
    """SIGTERM, the full grace period while any member lives, then SIGKILL.

    Signals go only to the verified group (see group_status), so a reused PID
    is never signalled. The grace period does not end when the leader alone
    exits: it ends when no live member remains or the time is up.
    """
    verified, live = group_status(ops, inflight)
    if not verified:
        return "gone"
    pgid = inflight["child_pgid"]
    ops.killpg(pgid, SIGTERM)
    started = ops.monotonic()
    while ops.monotonic() - started < KILL_GRACE_SECONDS:
        verified, live = group_status(ops, inflight)
        if not verified or not live:
            break
        ops.sleep(0.2)
    verified, live = group_status(ops, inflight)
    if verified and live:
        ops.killpg(pgid, SIGKILL)
        return "killed"
    return "terminated"


def end_card(ops, inflight):
    """Wait for the recorded card, stop its group once it is past its own limit, and
    return how it ended. It returns only when nothing of the card is left running;
    whatever cannot be read or does not die raises, so unknown never reads as gone."""
    if inflight.get("child_pid") is None:
        # its runner died between "about to launch" and "launched"
        found = ops.find_card(inflight["exec_copy"])
        if found is None:
            return "already_exited"
        inflight.update(child_pid=found[0], child_pgid=found[0], child_starttime_ticks=found[1])
    started, limit = inflight.get("started_monotonic_s"), inflight.get("max_runtime_seconds")
    timed = isinstance(started, (int, float)) and isinstance(limit, int)
    while group_status(ops, inflight)[1]:
        if not timed or ops.monotonic() - started > limit:
            break
        ops.sleep(1)
    else:
        return "already_exited"
    result = terminate_verified_group(ops, inflight)
    end = ops.monotonic() + KILL_GRACE_SECONDS
    while group_status(ops, inflight)[1]:
        if ops.monotonic() > end:
            raise Refusal(EXIT_REVOKE_INCOMPLETE, "card_survives_kill")
        ops.sleep(0.2)
    return result


def stuff_lines(data):
    """Relay `data` so that no relayed line can be a frame line.

    A line starting with FRAME_PREFIX or ESCAPE gets one more ESCAPE in
    front (as in SMTP dot-stuffing); every relayed line ends with a newline.
    Lines are split on b"\\n" only. Only the runner writes a line that starts
    with FRAME_PREFIX, so no card output, cut at any byte, can end in a frame."""
    if not data:
        return b""
    lines = data.split(b"\n")
    if data.endswith(b"\n"):
        lines.pop()
    return b"".join((ESCAPE + line if line.startswith((FRAME_PREFIX, ESCAPE)) else line) + b"\n"
                    for line in lines)


def output_frame(card_id, log_name, result, status, log_bytes, data):
    """The bytes `next` writes after a card: a header line, the copied bytes
    relayed by `stuff_lines`, and a trailer line repeating the header.

    Content goes out with status `complete` (the whole log, at most
    MAX_CARD_OUTPUT bytes) and `truncated_tail` (whole lines from the end of a
    longer log); `read_card_log` gives no data with any other status. `copied` counts the bytes
    before stuffing; `sha256` is their digest when they are the whole log
    (`complete`), otherwise `-`. The consumer side is `card_output.py`."""
    digest = sha256_hex(data) if status == "complete" else "-"
    fields = (f"card={card_id} log={log_name} result={result} status={status} "
              f"log_bytes={log_bytes} copied={len(data)} sha256={digest}").encode("ascii")
    return (FRAME_BEGIN + b" " + fields + b"\n" + stuff_lines(data)
            + FRAME_END + b" " + fields + b"\n")


class _CopyTimeout(Exception):
    pass


_unsaid = []  # (stream, bytes) kept back by _say until flush_notes


def _say(text, stream="stderr"):
    """Keep a message for `flush_notes`. Nothing is written here: a caller that
    does not read its pipe must never hold up a revocation or the lock."""
    data = text if isinstance(text, bytes) else text.encode("utf-8", "replace")
    _unsaid.append((stream, data if data.endswith(b"\n") else data + b"\n"))


def flush_notes(ops):
    """Write what `_say` kept back, each stream within its own time limit. Called
    only once the grant is settled and the lock released. Never raises."""
    kept, _unsaid[:] = list(_unsaid), []
    for stream, seconds in (("stdout", COPY_SECONDS), ("stderr", NOTE_SECONDS)):
        data = b"".join(part for name, part in kept if name == stream)
        try:
            if data:
                ops.write_out(data, seconds, stream)
        except Exception:  # output only: whatever happened is already recorded
            pass


def error_name(exc):
    """A short name for a host error: the errno name or the Refusal reason."""
    if isinstance(exc, Refusal):
        return exc.reason
    if isinstance(exc, OSError) and exc.errno is not None:
        return errno.errorcode.get(exc.errno, f"errno{exc.errno}")
    return type(exc).__name__


def _fields(record, keys):
    return " ".join(f"{key}={record[key]}" for key in keys if key in record)


# what a failed audit write still puts on stderr
SAY_KEYS = ("event", "marker_error", "revocation", "lock_error", "persistence_error",
            "runner_error", "failed_card", "recovery_card", "sudoers_absent", "leftovers")


def marker_error(ops, path):
    """Write the revoke marker. Returns None when it was written or the state
    directory is genuinely absent (create_marker returned without raising),
    otherwise a short error name such as `EIO`, `ENOTDIR` or a Refusal reason.
    ENOENT from anywhere but the state-directory lookup arrives as a Refusal."""
    try:
        ops.create_marker(path)
    except Exception as exc:  # whatever it is, the drop-in still goes
        error = error_name(exc)
    else:
        return None
    _say(f"marker_failed error={error}: removing the drop-in anyway (fail closed)")
    return error


def _note_signal(signum, frame):
    """Record and absorb the signals a terminal can send while the runner works.

    A Python handler, unlike SIG_IGN, is reset to the default on exec, so the
    card itself still receives SIGTERM normally."""
    _note_signal.received.append(signum)


_note_signal.received = []


class PosixOps:
    """Real host operations. Files are opened component by component with
    O_NOFOLLOW from `/`, and custody is checked on the open descriptor."""

    def __init__(self):
        if fcntl is None or not getattr(os, "O_NOFOLLOW", 0):
            raise Refusal(EXIT_REFUSED, "posix_required")
        self.trusted = {0, os.geteuid()}
        self.trusted_gids = {0, os.getegid()}
        self.stdout_fd, self.stderr_fd = 1, 2

    # time and identity
    def now(self):
        return int(time.time())

    def monotonic(self):
        return time.monotonic()

    def boottime(self):
        """Whole seconds since this boot; no wall-clock change moves it, and it
        also counts time spent suspended."""
        return int(time.clock_gettime(time.CLOCK_BOOTTIME))

    def sleep(self, seconds):
        time.sleep(seconds)

    def boot_id(self):
        with open("/proc/sys/kernel/random/boot_id", "rb") as handle:
            return handle.read(64).decode("ascii").strip()

    # path walking
    def _check_dir(self, fd, trusted):
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in trusted:
            raise Refusal(EXIT_REFUSED, "untrusted_directory")
        sticky_root = st.st_mode & stat.S_ISVTX and st.st_uid == 0
        if st.st_mode & 0o022 and not sticky_root:
            raise Refusal(EXIT_REFUSED, "writable_directory")

    def _parent(self, path, trusted):
        parts = path.split("/")
        if parts[0] != "" or any(p in ("", ".", "..") for p in parts[1:]):
            raise Refusal(EXIT_REFUSED, "unsafe_path")
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            self._check_dir(fd, trusted)
            for part in parts[1:-1]:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
                os.close(fd)
                fd = nfd
                self._check_dir(fd, trusted)
        except OSError:
            os.close(fd)
            raise Refusal(EXIT_REFUSED, "path_walk_failed") from None
        except Refusal:
            os.close(fd)
            raise
        return fd, parts[-1]

    def _read(self, path, uid, max_bytes, trusted):
        parent, name = self._parent(path, trusted)
        try:
            # O_NONBLOCK: a planted pipe is refused below instead of hanging here
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                         | os.O_NOCTTY, dir_fd=parent)
        except FileNotFoundError:
            raise Refusal(EXIT_REFUSED, "file_missing") from None
        except OSError:
            raise Refusal(EXIT_REFUSED, "file_open_failed") from None
        finally:
            os.close(parent)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1
                    or stat.S_IMODE(st.st_mode) != 0o600 or not 0 < st.st_size <= max_bytes):
                raise Refusal(EXIT_REFUSED, "file_custody")
            chunks, total = [], 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise Refusal(EXIT_REFUSED, "file_too_large")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def read_root_file(self, path, max_bytes):
        return self._read(path, os.geteuid(), max_bytes, self.trusted)

    def read_owner_file(self, path, owner_uid, max_bytes):
        return self._read(path, owner_uid, max_bytes, self.trusted | {owner_uid})

    def read_state(self, path):
        try:
            return self.read_root_file(path, 4 * 1024 * 1024)
        except Refusal as exc:
            if exc.reason == "file_missing":
                return None
            raise

    def write_state(self, path, data):
        parent, name = self._parent(path, self.trusted)
        tmp = f".{name}.{os.getpid()}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=parent)
            try:
                try:
                    write_all(fd, data)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
            except OSError:  # e.g. a full disk: the old state stays, the next try can write
                try:
                    os.unlink(tmp, dir_fd=parent)
                except OSError:
                    pass
                raise
            os.fsync(parent)
        finally:
            os.close(parent)

    def append_line(self, path, line):
        parent, name = self._parent(path, self.trusted)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in self.trusted:
                raise Refusal(EXIT_REFUSED, "log_custody")
            write_all(fd, line.encode("utf-8") + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    # the revoke marker: <state_dir>/expired
    def _state_dir_ok(self, st):
        """The state directory itself: a directory with the trusted owner and
        group and mode exactly 0700 (what the units' marker step requires)."""
        return (stat.S_ISDIR(st.st_mode) and st.st_uid in self.trusted
                and st.st_gid in self.trusted_gids and stat.S_IMODE(st.st_mode) == 0o700)

    def _marker_ok(self, st):
        """A genuine marker: one regular file, trusted owner and group, 0600."""
        return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid in self.trusted
                and st.st_gid in self.trusted_gids and stat.S_IMODE(st.st_mode) == 0o600)

    def marker_present(self, path):
        """For refusing to start a card: False only when the trusted state
        directory verifiably holds no `expired` entry (ENOENT). Any entry, of
        any type, and any walk or lookup error (ENOTDIR, ELOOP, EIO, custody)
        count as present, so a corrupted marker never lets a card start."""
        try:
            parent, name = self._parent(path, self.trusted)
        except (OSError, Refusal):
            return True
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        finally:
            os.close(parent)
        return True

    def marker_valid(self, path):
        """For excusing the drop-in's removal after a finishing card: True only
        when a genuine marker exists. The state directory is reached without
        following a symlink and must pass `_state_dir_ok`; `expired` is opened
        with O_NOFOLLOW|O_NONBLOCK and must pass `_marker_ok` on its descriptor.
        A directory, symlink, FIFO, loose or foreign file, extra hard link,
        missing entry or any lookup error returns False."""
        try:
            parent, name = self._parent(path, self.trusted)
        except (OSError, Refusal):
            return False
        try:
            if not self._state_dir_ok(os.fstat(parent)):
                return False
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                         | os.O_NOCTTY, dir_fd=parent)
        except OSError:
            return False
        finally:
            os.close(parent)
        try:
            return self._marker_ok(os.fstat(fd))
        except OSError:
            return False
        finally:
            os.close(fd)

    def create_marker(self, path):
        """Write and sync `<state_dir>/expired`. Returns True once written and
        False only when the state directory is genuinely absent: ENOENT while
        looking up the state directory or one of its parents. Every other
        lookup, custody, open, write or sync error raises OSError or Refusal,
        including ENOENT on the marker itself. What it leaves behind always
        passes `marker_valid`: an existing entry that would not (a directory,
        symlink, loose or foreign file) raises instead of counting as written."""
        parts = path.split("/")
        if parts[0] != "" or len(parts) < 3 or any(p in ("", ".", "..") for p in parts[1:]):
            raise Refusal(EXIT_REFUSED, "unsafe_path")
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            self._check_dir(fd, self.trusted)
            for part in parts[1:-1]:
                try:
                    nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=fd)
                except FileNotFoundError:
                    return False
                os.close(fd)
                fd = nfd
                self._check_dir(fd, self.trusted)
            if not self._state_dir_ok(os.fstat(fd)):
                raise Refusal(EXIT_REFUSED, "state_dir_custody")
            flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY | os.O_NONBLOCK
            created = True
            try:
                marker = os.open(parts[-1], flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
            except FileExistsError:  # reuse only an entry that is already a genuine marker
                created = False
                try:
                    marker = os.open(parts[-1], flags, dir_fd=fd)
                except FileNotFoundError:
                    raise Refusal(EXIT_REFUSED, "marker_create_enoent") from None
            except FileNotFoundError:
                raise Refusal(EXIT_REFUSED, "marker_create_enoent") from None
            try:
                if created:
                    os.fchmod(marker, 0o600)  # a restrictive umask must not leave it 0400
                if not self._marker_ok(os.fstat(marker)):
                    raise Refusal(EXIT_REFUSED, "marker_custody")
                os.fsync(marker)
            finally:
                os.close(marker)
            os.fsync(fd)
            return True
        finally:
            os.close(fd)

    def dir_status(self, path):
        """`ok` when every component of `path` is a trusted directory reached
        without following a symlink, `absent` when one is missing, otherwise
        `unsafe` (a file, symlink, loose directory or lookup error)."""
        parts = path.split("/")
        if parts[0] != "" or any(p in ("", ".", "..") for p in parts[1:]):
            return "unsafe"
        try:
            fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            return "unsafe"
        try:
            self._check_dir(fd, self.trusted)
            for part in parts[1:]:
                try:
                    nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=fd)
                except FileNotFoundError:
                    return "absent"
                os.close(fd)
                fd = nfd
                self._check_dir(fd, self.trusted)
            return "ok"
        except (OSError, Refusal):
            return "unsafe"
        finally:
            os.close(fd)

    def unlink(self, path):
        """Remove one name. Returns True when it is absent afterwards."""
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return not os.path.lexists(path)

    def remove_tree(self, path):
        if not os.path.lexists(path):
            return True
        if os.path.islink(path) or not os.path.isdir(path):
            return self.unlink(path)
        shutil.rmtree(path, ignore_errors=True)
        return not os.path.lexists(path)

    def try_lock(self, path):
        parent, name = self._parent(path, self.trusted)
        try:
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=parent)
        finally:
            os.close(parent)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd

    def release_lock(self, token):
        os.close(token)

    def write_exec_copy(self, directory, name, data):
        parent, leaf = self._parent(directory, self.trusted)
        try:
            try:
                os.mkdir(leaf, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            dfd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=parent)
        finally:
            os.close(parent)
        try:
            st = os.fstat(dfd)
            if st.st_uid not in self.trusted or stat.S_IMODE(st.st_mode) != 0o700:
                raise Refusal(EXIT_REFUSED, "exec_dir_custody")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
            try:
                write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
        return f"{directory}/{name}"

    # processes
    def _drop(self, owner):
        if owner is None:
            return {}
        uid, gid = owner
        if os.geteuid() == 0:
            return {"user": uid, "group": gid, "extra_groups": []}
        if os.geteuid() == uid:
            return {}
        raise Refusal(EXIT_REFUSED, "cannot_drop_privilege")

    def run(self, argv, timeout, stdin_path=None, owner=None):
        """Run one bounded command; returns (exit code, captured stdout). Its stderr
        never reaches the caller directly: a caller that does not read would hold the
        command up, and with it the lock. The first 4 KiB go to `_say`."""
        stdin = subprocess.DEVNULL
        fd = None
        if stdin_path is not None:
            fd = os.open(stdin_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stdin = fd
        try:
            proc = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=dict(CARD_ENV),
                                    cwd="/", start_new_session=True, umask=0o077, close_fds=True,
                                    **self._drop(owner))
            chunks, total, rc, notes = [], 0, None, b""
            deadline = time.monotonic() + timeout
            errors = proc.stderr.fileno()
            pipes = [proc.stdout.fileno(), errors]
            while pipes:
                left = deadline - time.monotonic()
                if left <= 0:
                    rc = 124
                    break
                ready, _, _ = select.select(pipes, [], [], min(left, 1.0))
                if not ready:
                    continue
                chunk = os.read(ready[0], 65536)
                if not chunk:
                    pipes.remove(ready[0])
                    continue
                if ready[0] == errors:
                    notes = (notes + chunk)[:4096]
                    continue
                total += len(chunk)
                chunks.append(chunk[:MAX_CHECK_OUTPUT + 1 - (total - len(chunk))])
                if total > MAX_CHECK_OUTPUT:  # hard cap: stop reading, stop the command
                    rc = 125
                    break
            proc.stdout.close()
            proc.stderr.close()
            if notes:
                _say(notes)
            code = None
            if rc is None:  # both closed: the deadline still bounds the exit
                try:
                    code = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    rc = 124
            if rc is not None:
                try:
                    os.killpg(proc.pid, SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            return (code if rc is None else rc), b"".join(chunks)[:MAX_CHECK_OUTPUT + 1]
        finally:
            if fd is not None:
                os.close(fd)

    def spawn_card(self, path, log_path):
        """Start the card in its own session; while it runs its output goes to a
        root-owned log, never directly to the caller's terminal, so a dropped
        caller cannot stop it. The returned handle keeps `log_fd`, a read-only
        descriptor of that same new file (checked by inode), for the copy."""
        directory, name = log_path.rsplit("/", 1)
        parent, leaf = self._parent(directory, self.trusted)
        try:
            try:
                os.mkdir(leaf, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            dfd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=parent)
        finally:
            os.close(parent)
        reader = None
        try:
            st = os.fstat(dfd)  # same custody rule as the exec directory
            if st.st_uid not in self.trusted or stat.S_IMODE(st.st_mode) != 0o700:
                raise Refusal(EXIT_REFUSED, "output_dir_custody")
            log = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600, dir_fd=dfd)
            try:
                os.fchmod(log, 0o600)  # a restrictive umask must not leave it 0400
                reader = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY,
                                 dir_fd=dfd)
                made, seen = os.fstat(log), os.fstat(reader)
                if (made.st_dev, made.st_ino) != (seen.st_dev, seen.st_ino):
                    raise Refusal(EXIT_REFUSED, "output_log_identity")
            except BaseException:
                os.close(log)
                if reader is not None:
                    os.close(reader)
                raise
        finally:
            os.close(dfd)
        try:
            proc = subprocess.Popen([BASH, path], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                    env=dict(CARD_ENV), cwd="/", start_new_session=True,
                                    umask=0o077, close_fds=True)
        except BaseException:
            os.close(reader)
            raise
        finally:
            os.close(log)
        proc.log_fd = reader
        return proc

    def _log_ok(self, st):
        """The card log: one regular file, trusted owner, mode 0600."""
        return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid in self.trusted
                and stat.S_IMODE(st.st_mode) == 0o600)

    def read_card_log(self, handle, cap, withhold=False):
        """Read the log this `next` created for its card, only through the
        descriptor `spawn_card` bound to that new inode; the name is never
        looked up again, so a later rename, link or symlink there cannot
        redirect the read. Returns (status, data, log_bytes); data is empty
        unless status is `complete` or `truncated_tail`:

        - `complete`: the whole log, at most `cap` bytes, unchanged while read;
        - `truncated_tail`: the log holds more than `cap` bytes; data is the
          whole lines within its last `cap` bytes (a failing card's refusal is
          at its end), never usable as the whole output;
        - `writers_live` (`withhold`): not read at all;
        - `custody`: the file is no longer one 0600 regular file with a trusted
          owner (for example unlinked, replaced at its name, or hard-linked);
        - `changed`: its size or mtime moved while it was read;
        - `unreadable`: no descriptor, or a read error."""
        fd, handle.log_fd = getattr(handle, "log_fd", None), None
        if fd is None:
            return "unreadable", b"", "-"
        try:
            before = os.fstat(fd)
            if withhold:
                return "writers_live", b"", before.st_size
            if not self._log_ok(before):
                return "custody", b"", before.st_size
            start = max(0, before.st_size - cap)  # over the cap: only its last `cap` bytes
            chunks, total = [], 0
            while total <= cap:
                chunk = os.pread(fd, min(65536, cap + 1 - total), start + total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            after = os.fstat(fd)
            if (after.st_size != start + total or before.st_size != after.st_size
                    or after.st_mtime_ns != before.st_mtime_ns or not self._log_ok(after)):
                return "changed", b"", after.st_size
            data = b"".join(chunks)
            if start == 0:
                return "complete", data, total
            # the tail starts after the first newline in it, so it holds only
            # whole lines: no cut-off line can look like a whole value
            cut = data.find(b"\n")
            return "truncated_tail", (data[cut + 1:] if cut >= 0 else b""), after.st_size
        except OSError:
            return "unreadable", b"", "-"
        finally:
            os.close(fd)

    def write_out(self, data, seconds, stream="stdout"):
        """Write `data` to this process's stdout (or stderr) within `seconds`.

        A closed reader gives EPIPE (Python ignores SIGPIPE); a reader that
        never drains is cut off by SIGALRM at the deadline. The descriptor's
        own flags are never changed: it is shared with sudo or the caller.
        Returns None, or an error name such as `EPIPE` or `timeout`."""
        fd = self.stdout_fd if stream == "stdout" else self.stderr_fd
        armed = [True]

        def on_alarm(signum, frame):
            if armed[0]:  # a late alarm, once disarmed, is a no-op
                armed[0] = False
                raise _CopyTimeout()
        try:
            old = signal.signal(signal.SIGALRM, on_alarm)
        except (ValueError, OSError):  # not the main thread: no bounded write
            return "no_deadline"
        error = None
        try:
            try:
                signal.setitimer(signal.ITIMER_REAL, seconds)
                view, done = memoryview(data), 0
                while done < len(data):
                    done += os.write(fd, view[done:done + 65536])
            finally:
                armed[0] = False
                signal.setitimer(signal.ITIMER_REAL, 0)
        except _CopyTimeout:
            error = "timeout"
        except OSError as exc:
            error = error_name(exc)
        finally:
            signal.signal(signal.SIGALRM, old)
        return error

    def shield_signals(self):
        """No terminal signal ends or stops `next` or `revoke` half-way (a stopped
        `next` would keep the lock). What the caller blocked or ignored is undone:
        a blocked SIGALRM would unbound `write_out`, and with SIGCHLD ignored the
        exit code of a failed card is lost and reads as 0."""
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT,
                       signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
            signal.signal(signum, _note_signal)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK, ())

    def find_card(self, path):
        """(PID, start time) of the live card running the exec copy at `path`, or None:
        for a card whose runner died before it could record the PID.

        Any login can start a process with the same arguments, so only one that is
        root in all its IDs and runs the real bash counts. The IDs come from `status`:
        the owner of /proc/<pid> itself reads as root for any undumpable process. One
        that ends meanwhile is not the card; one that cannot be read raises."""
        bash = os.stat(BASH)
        for entry in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{entry}/status", "rb") as handle:
                    status = dict(line.split(b":", 1) for line in handle.read().splitlines()
                                  if b":" in line)
                if not (set(map(int, status[b"Uid"].split())) <= self.trusted
                        and set(map(int, status[b"Gid"].split())) <= self.trusted_gids):
                    continue
                with open(f"/proc/{entry}/cmdline", "rb") as handle:
                    if handle.read(4096).split(b"\0")[:2] != [BASH.encode(), path.encode()]:
                        continue  # also a zombie, whose arguments are gone
                exe = os.stat(f"/proc/{entry}/exe")
            except (FileNotFoundError, ProcessLookupError):
                continue
            st = self.proc_stat(int(entry))
            if (st and st[0] != "Z" and st[1] == int(entry)
                    and (exe.st_dev, exe.st_ino) == (bash.st_dev, bash.st_ino)):
                return int(entry), st[2]
        return None

    def group_members(self, pgid):
        """[(pid, state)] for every process whose process group is pgid."""
        members = []
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                st = self.proc_stat(int(entry))
                if st is not None and st[1] == pgid:
                    members.append((int(entry), st[0]))
        return members

    def proc_stat(self, pid):
        """(state, pgid, starttime ticks) from /proc/<pid>/stat, or None when there is
        no such process. Any other error raises: unread is not gone."""
        try:
            with open(f"/proc/{int(pid)}/stat", "rb") as handle:
                data = handle.read(4096)
        except (FileNotFoundError, ProcessLookupError):
            return None
        fields = data[data.rindex(b")") + 2:].split()
        return fields[0].decode("ascii"), int(fields[2]), int(fields[19])

    def killpg(self, pgid, sig):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass

    # policy and units
    def sudoers_snapshot(self, directory):
        """One line per entry, or `unreadable:<errno>`, which never matches. An entry
        that vanishes while it is read (a revocation) gets one fresh look."""
        for last in (False, True):
            try:
                return self._sudoers_lines(directory)
            except FileNotFoundError as exc:
                if last:
                    return f"unreadable:{exc.errno}"
            except OSError as exc:
                return f"unreadable:{exc.errno}"

    def _sudoers_lines(self, directory):
        names = sorted(os.listdir(directory))
        lines = []
        for name in names:
            path = os.path.join(directory, name)
            st = os.lstat(path)
            digest = "-"
            if stat.S_ISREG(st.st_mode):
                with open(path, "rb") as handle:
                    digest = sha256_hex(handle.read())
            lines.append(f"{name} {stat.S_IFMT(st.st_mode):o} {st.st_uid}:{st.st_gid} "
                         f"{stat.S_IMODE(st.st_mode):o} {st.st_size} {digest}")
        return "\n".join(lines)

    def _tool(self, argv):
        """The exit code; 126 when the tool cannot be started (no memory, no
        process slot), so a revocation goes on and reports itself incomplete."""
        try:
            return self.run(argv, timeout=60)[0]
        except (OSError, MemoryError, subprocess.SubprocessError):
            return 126

    def visudo_check(self):
        return self._tool([VISUDO, "-c", "-q"])

    def systemctl(self, *args):
        return self._tool([SYSTEMCTL, *args])


class Runner:
    def __init__(self, plan_bytes, ops, production=True):
        self.plan = schema.load_plan(plan_bytes, production=production)
        self.plan_sha256 = sha256_hex(bytes(plan_bytes))
        self.ops = ops
        state_dir = self.plan.state_dir
        self.state_path = state_dir + "/state.json"
        self.lock_path = state_dir + "/runner.lock"
        self.audit_path = state_dir + "/audit.jsonl"
        self.marker_path = state_dir + "/expired"
        self.exec_dir = state_dir + "/exec"
        self.output_dir = state_dir + "/output"
        self.sudoers_dir = os.path.dirname(self.plan.sudoers_path)
        self.grant_owner = "0:0"  # uid:gid of the drop-in in sudoers_snapshot
        self.libexec_dir = os.path.dirname(self.plan.runner_path)
        self.check_card_text = schema.check_card_text
        self._ran_card = None  # (handle, card id, log path) of the card this `next` launched
        self._state = None  # what this `next` loaded and changed, for `_next_failed`
        self._launching = None  # the card, once `next` is at or past its spawn
        self._unspawned = False  # the in_flight record is this `next`'s own, before its spawn

    # state and logs
    def load_state(self):
        data = self.ops.read_state(self.state_path)
        if data is None:
            raise Refusal(EXIT_REFUSED, "state_missing")
        return decode_state(data, self.plan, self.plan_sha256)

    def save_state(self, state):
        self.ops.write_state(self.state_path, encode_state(state))

    def audit(self, record):
        record = dict(record, plan_sha256=self.plan_sha256, shape=self.plan.shape,
                      reviewed_evidence_sha256=self.plan.reviewed_evidence_sha256)
        self.ops.append_line(self.audit_path, json.dumps(record, sort_keys=True,
                                                         separators=(",", ":")))
        summary = " ".join(f"{key}={record[key]}" for key in
                           ("card_id", "event", "exit_code", "recovery_card") if key in record)
        try:
            self.ops.append_line(self.plan.cards_log_path, f"utc={self.ops.now()} {summary}")
        except (OSError, Refusal):
            pass  # the root audit line above is authoritative

    # revocation
    def cleanup_artifacts(self):
        ops = self.ops
        ops.systemctl("stop", TIMER_UNIT)
        ops.systemctl("disable", BOOT_UNIT)
        units = (f"{RUNTIME_UNIT_DIR}/{TIMER_UNIT}", f"{RUNTIME_UNIT_DIR}/{TIMER_SERVICE}",
                 f"{PERSISTENT_UNIT_DIR}/{BOOT_UNIT}", f"{BOOT_WANTS_DIR}/{BOOT_UNIT}")
        leftovers = [path for path in units if not ops.unlink(path)]
        ops.systemctl("daemon-reload")
        for path in (self.libexec_dir, self.plan.review_dir, self.plan.inputs_dir,
                     self.plan.large_dir):
            if not ops.remove_tree(path):
                leftovers.append(path)
        # the exec copies live under the state directory: never follow an
        # unsafe one (a symlink, file or loose directory) to remove them
        state_dir = ops.dir_status(self.plan.state_dir)
        if state_dir == "ok":
            if not ops.remove_tree(self.exec_dir):
                leftovers.append(self.exec_dir)
        elif state_dir != "absent":
            leftovers.append(self.exec_dir)
        return leftovers

    def mark_revoked(self):
        """The marker always comes before the unlink, so a card finishing in
        between sees the removal as the excused `session2_grant_revoked`.

        Returns None when the marker was written or the state directory is
        genuinely absent, otherwise the marker error. The caller still removes
        the drop-in, records the error and reports an incomplete revocation."""
        return marker_error(self.ops, self.marker_path)

    def _audit_or_say(self, record):
        """Audit after the drop-in is gone; a failed audit write goes to stderr."""
        try:
            self.audit(record)
        except Exception as exc:
            shown = dict(record, marker_error=record.get("marker_error"))
            _say(f"audit_failed {_fields(shown, SAY_KEYS)}: {exc}")

    def _persist(self, state, record):
        """Save the state, then audit `record`, before the revocation that
        follows. Neither failure may stop that revocation: the error comes back
        for the final record (making it incomplete) and goes to stderr after it,
        with the failed and recovery cards. Returns None or the error text."""
        errors = []
        try:
            self.save_state(state)
        except (OSError, Refusal) as exc:
            errors.append(f"state_write:{error_name(exc)}")
            record = dict(record, persistence_error=errors[0])
        try:
            self.audit(record)
        except (OSError, Refusal) as exc:
            errors.append(f"audit:{error_name(exc)}")
        if not errors:
            return None
        error = ",".join(errors)
        _say(f"persistence_failed event={record.get('event')} "
             f"failed_card={record.get('failed_card', record.get('card_id'))} "
             f"recovery_card={record.get('recovery_card')} "
             f"marker_error={record.get('marker_error')} persistence_error={error}")
        return error

    def _unsettled(self, state):
        """The card that may still run, as fields for the record, or None. Without the
        lock `state` is None and the record is only read; no readable record counts as
        a card, unless there is no state directory: then nothing was ever started."""
        if state is None:
            state = self._state_or_none()
            if state is None:
                absent = self.ops.dir_status(self.plan.state_dir) == "absent"
                return None if absent else {"unsettled": "no_readable_record"}
        if state["in_flight"] is None:
            return None
        return dict(self._card_fields(state["in_flight"]), unsettled="in_flight")

    @staticmethod
    def _card_fields(card):
        return {"failed_card": card.get("card_id"), "recovery_card": card.get("recovery_card")}

    def revoke(self, state, event, extra=None, prior_marker_error=None, failures=None,
               after_reboot=False):
        """Remove the grant first, then every runner artifact. Idempotent.

        This is the only way to the cleanup, and it holds one rule: while a card may
        still run that nobody has settled, only the grant goes. The runner, both
        cleanup units, the exec copy and the record stay, the status is not "revoked",
        and the timer's service starts now, waits for the lock and settles the card.

        Returns False (an incomplete revocation) in that case, and when the
        drop-in or an artifact remains, visudo fails, the revoke marker could
        not be written now or earlier in this command (`prior_marker_error`),
        or a caller reports another failure (`failures`: lock or persistence
        errors, recorded as given)."""
        ops = self.ops
        failures = {key: value for key, value in (failures or {}).items() if value is not None}
        marker_err = self.mark_revoked() or prior_marker_error
        sudoers_absent = ops.unlink(self.plan.sudoers_path)
        visudo_rc = ops.visudo_check()
        unsettled = None if after_reboot else self._unsettled(state)
        if unsettled:
            extra = dict(unsettled, **(extra or {}))
            leftovers = [self.libexec_dir]
        else:
            leftovers = self.cleanup_artifacts()
        if state is not None:
            state["expired"] = True
            if not unsettled:
                if state["status"] in ("active", "complete"):
                    state["status"] = "revoked"
                state["revoked_event"] = event
            state["history"].append({"card_id": schema.REVOKE_CARD, "event": event,
                                     "utc": ops.now()})
            try:
                self.save_state(state)
            except (OSError, Refusal):
                leftovers.append(self.state_path)
        ok = (sudoers_absent and visudo_rc == 0 and not leftovers and marker_err is None
              and not failures)
        record = {"card_id": schema.REVOKE_CARD, "event": event, "sudoers_absent": sudoers_absent,
                  "visudo_rc": visudo_rc, "leftovers": leftovers, "finished_utc": ops.now()}
        record.update(extra or {})
        record.update(failures)
        record.update(marker_error=marker_err, revocation="complete" if ok else "incomplete")
        if not ok:
            _say(f"revoke_incomplete marker_error={marker_err} sudoers_absent={sudoers_absent} "
                 + _fields(record, ("event", "lock_error", "persistence_error", "failed_card",
                                    "recovery_card", "unsettled", "visudo_rc", "leftovers")))
        self._audit_or_say(record)
        if unsettled:
            ops.systemctl("start", "--no-block", TIMER_SERVICE)
        return ok

    def _abort(self, state, status, record, code, failure=None):
        state["in_flight"] = None
        state["status"] = status
        state["history"].append({"card_id": record["card_id"], "event": status,
                                 "exit_code": record.get("exit_code"), "utc": self.ops.now()})
        error = self._persist(state, dict(record, event=status))
        errors = ",".join(e for e in (failure, error) if e) or None
        self.revoke(state, f"revoked_after_{status}",
                    {"failed_card": record["card_id"], "recovery_card": record.get("recovery_card")},
                    failures={"persistence_error": errors})
        return code

    def settle_stale_in_flight(self, state, context):
        """A card recorded in flight whose runner is gone (or a timer/revoke that
        finds one). Remove the grant, let the card run to its own limit, then
        stop its verified group and record aborted_mid_card. Returns the record.

        Only a card that is certainly gone leaves in_flight. If that cannot be
        established, `settle_error` says why, in_flight stays, and the caller's
        `revoke` keeps what is needed to settle it later. `persistence_error` (a
        failed state write or audit, also noted for stderr with the failed and
        recovery cards) never stops that final revocation either; both make it
        incomplete."""
        ops = self.ops
        inflight = state["in_flight"]
        marker_err = self.mark_revoked()
        ops.unlink(self.plan.sudoers_path)
        record = dict(self._card_fields(inflight), card_id=inflight.get("card_id"),
                      exit_code=None, stale_from=context, signal=None, marker_error=marker_err,
                      persistence_error=None, settle_error=None)
        try:
            record["signal"] = end_card(ops, inflight)
        except Exception as exc:
            record["settle_error"] = error_name(exc)
            return record
        state["in_flight"] = None
        state["status"] = "aborted_mid_card"
        state["history"].append({"card_id": record["card_id"], "event": "aborted_mid_card",
                                 "exit_code": None, "utc": ops.now()})
        record["persistence_error"] = self._persist(state, dict(record, event="aborted_mid_card"))
        return record

    def start_refusal(self, state, snapshot, reserve):
        """The final launch decision, under the lock, after every other check.

        Returns (refusal or None, launch_utc). The clock is read last, after the
        boot ID, the marker, the in-memory and persisted state and the
        /etc/sudoers.d snapshot, and that one checked value is the start time.
        The monotonic clock is checked with it, on the boot just confirmed.
        `reserve` seconds must be left in the grant, for a deadline the card sets.
        """
        ops, plan = self.ops, self.plan
        if ops.marker_present(self.marker_path):
            return "revoked_marker", None
        if state["expired"] or state["status"] != "active":
            return "state_expired", None
        persisted = self._state_or_none()
        if persisted is None or persisted["expired"] or persisted["status"] != "active":
            return "state_expired", None
        if ops.boot_id() != plan.boot_id:
            return "wrong_boot", None
        if not grant_in_snapshot(snapshot, os.path.basename(plan.sudoers_path),
                                 state["grant_sha256"], self.grant_owner):
            return "grant_missing", None
        if ops.marker_present(self.marker_path):
            return "revoked_marker", None
        boottime, launch_utc = ops.boottime(), ops.now()
        return schema.clock_refusal(plan, launch_utc, boottime, reserve), launch_utc

    # verbs
    def _flushed(self, verb):
        """Run one verb; only once it is through with grant and lock, say so."""
        self._state = None
        try:
            return verb()
        except Exception as exc:
            return self._given_up(exc)
        finally:
            flush_notes(self.ops)

    def cmd_next(self):
        """Either run exactly the reviewed card or remove the grant.

        The grant outlives this call in two cases only: the card ran, exited 0 and
        is recorded as completed, or another runner holds the lock (`runner_busy`)
        and that one is bound by the same rule. Everything else ends in a revocation:
        a refusal, and any exception from any step (`_next_failed`). A runner that is
        killed cannot act; a card never starts before it is recorded as in flight, so
        the next `next`, the timer or the boot cleanup settles what it left."""
        ops, lock, code = self.ops, None, None
        self._ran_card, self._state, self._launching = None, None, None
        self._unspawned = False
        try:
            ops.shield_signals()
            lock = ops.try_lock(self.lock_path)
            if lock is None:
                _say("refuse runner_busy")
                code = EXIT_BUSY
            else:
                code = self._next_locked()
        except Exception as exc:
            code = self._next_failed(exc, locked=lock is not None)
        try:
            if lock is not None:
                ops.release_lock(lock)
        except Exception as exc:
            marker_error(ops, self.marker_path)
            ops.unlink(self.plan.sudoers_path)
            _say(f"lock_release_failed error={error_name(exc)}: grant removed")
            code = EXIT_REVOKE_INCOMPLETE
        flush_notes(ops)
        # each return path after a launch, once `next` has finished with the
        # card and released the lock
        ran, self._ran_card = self._ran_card, None
        if ran is not None:
            self.copy_card_output(ran, code)
        return code

    def _next_failed(self, exc, locked):
        """An exception no step of `next` expected. The marker and the drop-in come
        first and depend on nothing else; then a card that may be live is settled
        (it runs to its own limit), then the normal revocation. Returns the code."""
        ops, state, error = self.ops, self._state, error_name(exc)
        marker_err = self.mark_revoked()
        try:
            ops.unlink(self.plan.sudoers_path)
        except Exception:
            pass  # `revoke` below tries again
        try:
            if not locked:
                return self._revoke_unlocked("refused_lock_failed", marker_err, exc)
            extra, failures, code = {"refusal": error}, {"runner_error": error}, EXIT_REFUSED
            if self._launching:
                extra.update(failed_card=self._launching.id,
                             recovery_card=self._launching.recovery_card)
                code = EXIT_REVOKE_INCOMPLETE  # unless in_flight says the card is not settled
            stale = state is not None and state["in_flight"] is not None
            if stale and self._unspawned:  # its own record, and nothing was launched
                extra["refused_card"] = state["in_flight"]["card_id"]
                state["in_flight"], state["status"] = None, "aborted"
            elif stale:
                code = EXIT_CARD_FAILED if self._launching else EXIT_REFUSED
                settled = self.settle_stale_in_flight(state, "next_error")
                marker_err = marker_err or settled["marker_error"]
                failures.update(self._settle_failures(settled))
                extra.update(self._card_fields(settled), signal=settled["signal"])
            self.revoke(state, "revoked_after_error", extra, prior_marker_error=marker_err,
                        failures=failures)
            return EXIT_REVOKE_INCOMPLETE if self._unsettled(state) else code
        except Exception as again:
            return self._given_up(again, error)

    @staticmethod
    def _settle_failures(record):
        return {key: record[key] for key in ("persistence_error", "settle_error")}

    def _given_up(self, exc, first=None):
        """The last resort of every verb, when even its revocation raised: the grant goes,
        whatever else is left stays, and the timer's service takes over."""
        ops, error = self.ops, error_name(exc)
        marker_err = self.mark_revoked()
        try:
            sudoers_absent = ops.unlink(self.plan.sudoers_path)
        except Exception:
            sudoers_absent = False  # the timer's service and the boot cleanup remove it too
        record = {"card_id": schema.REVOKE_CARD, "event": "revoke_failed", "runner_error": error,
                  "first_error": first, "sudoers_absent": sudoers_absent,
                  "marker_error": marker_err, "revocation": "incomplete"}
        try:
            record.update(self._unsettled(self._state) or {})
        except Exception:
            record["unsettled"] = "unknown"
        self._audit_or_say(record)
        _say("revoke_incomplete " + _fields(record, ("event", "runner_error", "first_error",
                                                     "sudoers_absent", "failed_card",
                                                     "recovery_card", "unsettled")))
        try:
            ops.systemctl("start", "--no-block", TIMER_SERVICE)
        except Exception:
            pass  # the timer still fires at expiry
        return EXIT_REVOKE_INCOMPLETE

    def copy_card_output(self, ran, code):
        """Copy the log of the card this `next` just ran to stdout, framed.

        It starts only after `next` has finished with the card and released
        the lock, and it changes nothing `next` recorded: it reads /proc and
        the log descriptor and writes stdout and stderr. It is not evidence of
        the outcome (`result` in the frame is only the exit code `next` is
        about to return). The root-only state.json and audit.jsonl are the
        record, as far as they could be written. The exit status and the
        cards.log line are advisory: neither alone shows that the grant was
        removed. It catches its own errors; its write to stdout and its
        best-effort note on stderr are each bounded in time. The log goes out
        whole (`complete`) or as a labelled tail of whole lines (`truncated_tail`);
        while a member of the card's process group lives it is not read at
        all (`writers_live`). See `PosixOps.read_card_log`."""
        handle, card_id, log_path = ran
        ops = self.ops
        try:
            # a member of the card's process group still alive could still write
            try:
                live = [m for m in ops.group_members(handle.pid) if m[1] != "Z"]
            except OSError:
                live = [None]  # unknown counts as alive
            status, data, size = ops.read_card_log(handle, MAX_CARD_OUTPUT, withhold=bool(live))
            frame = output_frame(card_id, log_path.rsplit("/", 1)[1], code, status, size, data)
            error = ops.write_out(frame, COPY_SECONDS)
        except Exception as exc:  # pragma: no cover - defensive: the result stands
            status, size, error = "unreadable", "-", type(exc).__name__
        notes = []
        if status != "complete":
            notes.append(f"card_output_not_copied card={card_id} status={status} "
                         f"log_bytes={size}: the log stays in root custody")
        if error is not None:
            notes.append(f"card_output_copy_failed card={card_id} error={error}: "
                         "the stdout copy is incomplete")
        if notes:
            try:
                ops.write_out(("\n".join(notes) + "\n").encode("ascii", "replace"), NOTE_SECONDS,
                              "stderr")
            except Exception:  # pragma: no cover - defensive
                pass

    def _refuse_late(self, state, card, copy, reason):
        self.ops.remove_tree(copy)
        _say(f"refuse {card.id}: {reason}")
        self.revoke(state, "refused_expired", {"refused_card": card.id, "refusal": reason,
                                               "recovery_card": card.recovery_card})
        return EXIT_EXPIRED

    def _next_locked(self):
        ops, plan = self.ops, self.plan
        state = self._state = self.load_state()
        if state["in_flight"] is not None:  # first: whatever the status says, a card may live
            record = self.settle_stale_in_flight(state, "next")
            self.revoke(state, "revoked_after_aborted_mid_card", self._card_fields(record),
                        prior_marker_error=record["marker_error"],
                        failures=self._settle_failures(record))
            return EXIT_REVOKE_INCOMPLETE if self._unsettled(state) else EXIT_REFUSED
        if state["status"] != "active":
            # the grant of an ended plan should be gone; whatever left it, remove it
            _say(f"refuse status={state['status']}")
            self.revoke(state, "refused_status", {"refusal": f"status_{state['status']}"})
            return EXIT_REFUSED
        if (state["expired"] or ops.marker_present(self.marker_path) or ops.boot_id() != plan.boot_id
                or schema.clock_refusal(plan, ops.now(), ops.boottime())):
            self.revoke(state, "refused_expired")
            return EXIT_EXPIRED
        index = state["next_index"]
        if index >= len(plan.cards):
            ok = self.revoke(state, "complete")
            return EXIT_OK if ok else EXIT_REVOKE_INCOMPLETE
        card = plan.cards[index]
        base = {"card_id": card.id, "review_sha256": card.review_sha256,
                "recovery_card": card.recovery_card, "exit_code": None}
        try:
            reviews = {}  # this card and every later one: is there time for all of them?
            for later in plan.cards[index:]:
                data = ops.read_root_file(f"{plan.review_dir}/{later.id}.sh", schema.MAX_CARD_BYTES)
                if sha256_hex(data) != later.review_sha256:
                    raise Refusal(EXIT_REFUSED, "review_digest_mismatch")
                reviews[later.id] = data
            review = reviews[card.id]
            self.check_card_text(review, card, plan)
            reserve = schema.time_needed(reviews, plan, index)
            issued = ops.read_owner_file(f"{plan.issued_dir}/{card.id}-issued.sh", plan.owner_uid,
                                         schema.MAX_CARD_BYTES)
            values = schema.check_issued_card(review, issued, card, ops.now(),
                                              set(state["used_nonces"]), plan.boot_id)
            nonce = values[schema.NONCE_NAME]
            base.update(issued_sha256=sha256_hex(issued), nonce=nonce)
            copy = ops.write_exec_copy(self.exec_dir, f"{card.id}.{nonce[:16]}.sh", issued)
            rc, _ = ops.run([BASH, "-n", copy], timeout=SYNTAX_TIMEOUT_SECONDS)
            if rc != 0:
                raise Refusal(EXIT_REFUSED, "bash_syntax")
            rc, out = ops.run([BASH, "-s", "--", "--check"], timeout=CHECK_TIMEOUT_SECONDS,
                              stdin_path=copy, owner=(plan.owner_uid, plan.owner_gid))
            if out:
                _say(stuff_lines(out), "stdout")  # no frame lines
            verdict = check_verdict(out)
            if rc != 0 or len(out) > MAX_CHECK_OUTPUT or verdict:
                raise Refusal(EXIT_REFUSED, f"{verdict or 'check_failed'} rc={rc}")
        except (Refusal, schema.PlanError, OSError, MemoryError) as exc:
            # an OSError here is the host's, e.g. a full disk under the exec copy
            _say(f"refuse {card.id}: {exc}")
            return self._abort(state, "aborted", dict(base, refusal=str(exc)), EXIT_REFUSED)

        late, _ = self.start_refusal(state, ops.sudoers_snapshot(self.sudoers_dir), reserve)
        if late:
            return self._refuse_late(state, card, copy, late)
        # On record before anything starts, so a runner that dies from here on leaves
        # the card named; the PID follows. If it cannot be written, nothing starts.
        inflight = {"card_id": card.id, "child_pid": None, "child_pgid": None,
                    "child_starttime_ticks": None, "exec_copy": copy,
                    "started_monotonic_s": ops.monotonic(),
                    "max_runtime_seconds": card.max_runtime_seconds,
                    "recovery_card": card.recovery_card}
        state["used_nonces"].append(nonce)
        self._unspawned = True
        state["in_flight"] = inflight
        try:
            self.save_state(state)
        except (OSError, Refusal) as exc:
            error = f"state_write:{error_name(exc)}"
            _say(f"refuse {card.id}: {error}")
            ops.remove_tree(copy)
            return self._abort(state, "aborted", dict(base, refusal=error), EXIT_REFUSED, error)
        before = ops.sudoers_snapshot(self.sudoers_dir)
        late, launch_utc = self.start_refusal(state, before, reserve)
        if late:  # expiry, revocation or a lost grant while the checks ran
            state["in_flight"] = None  # nothing started: the nonce was not used either
            state["used_nonces"].remove(nonce)
            return self._refuse_late(state, card, copy, late)
        started_utc = launch_utc  # the exact value the deadline check accepted
        log_path = f"{self.output_dir}/{card.id}.{nonce[:16]}.log"
        self._launching, self._unspawned = card, False
        try:
            handle = ops.spawn_card(copy, log_path)
        except (Refusal, OSError) as exc:
            _say(f"refuse {card.id}: {exc}")
            ops.remove_tree(copy)
            return self._abort(state, "aborted", dict(base, refusal=f"spawn: {exc}"), EXIT_REFUSED)
        self._ran_card = (handle, card.id, log_path)  # cmd_next copies its log at the end
        st = ops.proc_stat(handle.pid)  # all or nothing: a PID alone could not be settled
        inflight.update(child_pid=handle.pid, child_pgid=handle.pid,
                        child_starttime_ticks=st[2] if st else -1,
                        started_monotonic_s=ops.monotonic())
        inflight_error = None
        try:
            self.save_state(state)
        except (OSError, Refusal) as exc:  # still supervise the card, then fail it closed
            inflight_error = f"state_write:{error_name(exc)}"
            _say(f"persistence_failed event=in_flight failed_card={card.id} "
                 f"recovery_card={card.recovery_card} persistence_error={inflight_error}")

        timed_out = False
        while True:
            rc = handle.poll()
            elapsed = ops.monotonic() - inflight["started_monotonic_s"]
            if rc is not None:
                timed_out = rc != 0 and elapsed > card.max_runtime_seconds
                break
            if elapsed > card.max_runtime_seconds:
                if terminate_verified_group(ops, inflight) == "gone" and handle.poll() is None:
                    ops.killpg(handle.pid, SIGKILL)  # our own unreaped child
                rc = handle.wait()
                timed_out = True
                break
            ops.sleep(POLL_SECONDS)
        sudoers_status = sudoers_delta(before, ops.sudoers_snapshot(self.sudoers_dir),
                                       os.path.basename(plan.sudoers_path), state["grant_sha256"],
                                       ops.marker_valid(self.marker_path))
        ops.remove_tree(copy)
        record = dict(base, started_utc=started_utc, finished_utc=ops.now(), exit_code=rc,
                      output_log=log_path,
                      sudoers_d_status=sudoers_status, elapsed_seconds=round(elapsed, 3),
                      max_runtime_seconds=card.max_runtime_seconds)
        if inflight_error:
            record["persistence_error"] = inflight_error
        if timed_out:
            return self._abort(state, "aborted_mid_card", record, EXIT_TIMEOUT, inflight_error)
        if (rc != 0 or sudoers_status not in ("unchanged", "session2_grant_revoked")
                or inflight_error):
            return self._abort(state, "aborted", record, EXIT_CARD_FAILED, inflight_error)

        state["in_flight"] = None
        state["next_index"] = index + 1
        state["history"].append({"card_id": card.id, "event": "completed", "exit_code": 0,
                                 "utc": ops.now()})
        error = self._persist(state, dict(record, event="completed"))
        if error is not None:  # the continuation prefix cannot be recorded: fail closed
            self.revoke(state, "revoked_after_persistence_failure",
                        {"failed_card": card.id, "recovery_card": card.recovery_card,
                         "card_exit_code": 0}, failures={"persistence_error": error})
            return EXIT_REVOKE_INCOMPLETE
        if ops.marker_present(self.marker_path):
            self.revoke(state, "revoked_after_inflight_finish")
            return EXIT_EXPIRED
        if state["next_index"] == len(plan.cards):
            state["status"] = "complete"
            ok = self.revoke(state, "complete")
            return EXIT_OK if ok else EXIT_REVOKE_INCOMPLETE
        return EXIT_OK

    def cmd_revoke(self):
        return self._flushed(self._revoke_verb)

    def _revoke_verb(self):
        ops = self.ops
        marker_err = self.mark_revoked()
        ops.unlink(self.plan.sudoers_path)
        try:
            lock = ops.try_lock(self.lock_path)
        except (OSError, Refusal) as exc:
            return self._revoke_unlocked("revoked_by_owner", marker_err, exc)
        if lock is None:
            record = {"card_id": schema.REVOKE_CARD, "event": "revoke_pending_inflight",
                      "marker_error": marker_err}
            if marker_err is not None:
                record["revocation"] = "incomplete"
                _say(f"revoke_incomplete marker_error={marker_err}")
            self._audit_or_say(record)
            _say("revoke_pending_inflight: the running card finishes, then cleanup runs")
            return EXIT_BUSY if marker_err is None else EXIT_REVOKE_INCOMPLETE
        try:
            state = self._state = self._state_or_none()
            extra, failures = {}, None
            if state is not None and state["in_flight"] is not None:
                record = self.settle_stale_in_flight(state, "revoke")
                extra = self._card_fields(record)
                marker_err = marker_err or record["marker_error"]
                failures = self._settle_failures(record)
            ok = self.revoke(state, "revoked_by_owner", extra, prior_marker_error=marker_err,
                             failures=failures)
            return EXIT_OK if ok else EXIT_REVOKE_INCOMPLETE
        finally:
            ops.release_lock(lock)

    def _revoke_unlocked(self, event, marker_err, exc, extra=None):
        """The lock cannot be taken (a broken state directory, a planted lock
        file, or a holder that does not finish). The drop-in is already gone.
        Without the lock the state is never written, only read: if no card can
        be running, every other artifact is still removed (exec copies only
        through a safe state directory). The result is an incomplete revocation,
        on the audit log or, if that write fails too, on stderr."""
        lock_error = error_name(exc)
        _say(f"lock_failed error={lock_error}: revoking without the lock")
        self.revoke(None, event, extra, prior_marker_error=marker_err,
                    failures={"lock_error": lock_error})
        return EXIT_REVOKE_INCOMPLETE

    def _state_or_none(self):
        try:
            return self.load_state()
        except (Refusal, OSError):
            return None

    def cmd_timer_expire(self):
        """Grant expiry: revoke now, but never kill a card before its own limit."""
        return self._flushed(self._timer_verb)

    def _timer_verb(self):
        ops = self.ops
        marker_err = self.mark_revoked()  # first: a `next` already past sudo cannot start a new card
        ops.unlink(self.plan.sudoers_path)
        visudo_rc = ops.visudo_check()
        # the grant is already gone; a failed audit goes to stderr and cleanup continues
        self._audit_or_say({"card_id": schema.REVOKE_CARD, "event": "timer_expire_started",
                            "visudo_rc": visudo_rc, "marker_error": marker_err})
        waited, killed, card, idle_since = False, None, None, ops.monotonic()
        while True:
            try:
                lock = ops.try_lock(self.lock_path)
            except (OSError, Refusal) as exc:
                return self._revoke_unlocked(
                    "aborted_mid_card" if killed is not None else "revoked_by_timer", marker_err,
                    exc, self._card_extra(card, killed))
            if lock is not None:
                break
            waited = True
            state = self._state_or_none()
            inflight = state and state["in_flight"]
            started = inflight.get("started_monotonic_s") if inflight else None
            limit = inflight.get("max_runtime_seconds") if inflight else None
            timed = isinstance(started, (int, float)) and isinstance(limit, int)
            if timed and ops.monotonic() - started <= limit:
                idle_since = ops.monotonic()  # a card within its own limit
            elif timed and killed is None:
                killed = terminate_verified_group(ops, inflight)
                card, idle_since = inflight, ops.monotonic()
            if ops.monotonic() - idle_since > LOCK_WAIT_SECONDS:
                return self._revoke_unlocked(
                    "aborted_mid_card" if killed is not None else "revoked_by_timer", marker_err,
                    Refusal(EXIT_REFUSED, "lock_holder_stuck"), self._card_extra(card, killed))
            ops.sleep(1)
        try:
            state = self._state = self._state_or_none()
            failures = None
            if state is not None and state["in_flight"] is not None:
                # its runner died: the card may still be live, so settle it first
                card = dict(state["in_flight"])
                settled = self.settle_stale_in_flight(state, "timer_expire")
                killed = settled["signal"]
                marker_err = marker_err or settled["marker_error"]
                failures = self._settle_failures(settled)
            if killed is not None:
                event = "aborted_mid_card"
            elif waited:
                event = "revoked_by_timer_after_inflight_finish"
            else:
                event = "revoked_by_timer"
            ok = self.revoke(state, event, self._card_extra(card, killed),
                             prior_marker_error=marker_err, failures=failures)
            return EXIT_OK if ok else EXIT_REVOKE_INCOMPLETE
        finally:
            ops.release_lock(lock)

    @staticmethod
    def _card_extra(card, killed):
        if card is None:
            return {}
        return dict(Runner._card_fields(card), signal=killed,
                    max_runtime_seconds=card.get("max_runtime_seconds"))

    def cmd_boot_cleanup(self):
        return self._flushed(self._boot_verb)

    def _boot_verb(self):
        ops = self.ops
        marker_err = self.mark_revoked()
        ops.unlink(self.plan.sudoers_path)
        try:
            lock = ops.try_lock(self.lock_path)
        except (OSError, Refusal):
            lock = None
        try:
            state = self._state_or_none()
            extra = {}
            if state is not None and state["in_flight"]:
                inflight = state["in_flight"]
                extra = self._card_fields(inflight)
                state["in_flight"] = None
                state["status"] = "aborted_mid_card"
            ok = self.revoke(state, "revoked_on_reboot", extra, prior_marker_error=marker_err,
                             after_reboot=True)  # no card outlives its boot
            return EXIT_OK if ok else EXIT_REVOKE_INCOMPLETE
        finally:
            if lock is not None:
                ops.release_lock(lock)


USAGE = ("usage: session2_runner.py next|revoke  (plan on ARXCOVO_SESSION2_PLAN_FD)\n"
         "       session2_runner.py --timer-expire|--boot-cleanup --plan PATH --plan-sha256 HEX")


def _read_plan_fd():
    text = os.environ.get("ARXCOVO_SESSION2_PLAN_FD", "")
    if not text.isdigit() or len(text) > 6 or int(text) < 3:
        raise Refusal(EXIT_USAGE, "plan_fd")
    fd = int(text)
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600
            or not 0 < st.st_size <= schema.MAX_PLAN_BYTES):
        raise Refusal(EXIT_REFUSED, "plan_fd_custody")
    data = os.pread(fd, schema.MAX_PLAN_BYTES + 1, 0)
    os.close(fd)
    return data


def fail_closed(ops, paths=schema.PRODUCTION_PATHS):
    """Remove the grant when the plan cannot be loaded: the revoke marker first
    (a missing state directory means nothing ever ran), then the drop-in.

    Returns None, or the marker error after the drop-in is removed; the error
    is then recorded in the audit log (or on stderr if that write fails too)."""
    marker_err = marker_error(ops, paths["state_dir"] + "/expired")
    sudoers_absent = ops.unlink(paths["sudoers_path"])
    if marker_err is not None:
        _say(f"revoke_incomplete marker_error={marker_err} sudoers_absent={sudoers_absent}")
        record = {"card_id": schema.REVOKE_CARD, "event": "fail_closed",
                  "marker_error": marker_err, "revocation": "incomplete",
                  "sudoers_absent": sudoers_absent}
        try:
            ops.append_line(paths["state_dir"] + "/audit.jsonl",
                            json.dumps(record, sort_keys=True, separators=(",", ":")))
        except (OSError, Refusal) as exc:
            _say(f"audit_failed event=fail_closed marker_error={marker_err}: {exc}")
    return marker_err


def _end(text, code):
    _say(text)
    flush_notes(PosixOps())
    return code


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv in (["next"], ["revoke"]):
            if os.geteuid() != 0 or os.getuid() != 0:
                raise Refusal(EXIT_REFUSED, "not_root")
            ops = PosixOps()
            try:
                ops.shield_signals()
                runner = Runner(_read_plan_fd(), ops, production=True)
                return runner.cmd_next() if argv == ["next"] else runner.cmd_revoke()
            except Exception:
                fail_closed(ops)
                raise
            finally:
                flush_notes(ops)
        if (len(argv) == 5 and argv[0] in ("--timer-expire", "--boot-cleanup")
                and argv[1] == "--plan" and argv[3] == "--plan-sha256"):
            if os.geteuid() != 0:
                raise Refusal(EXIT_REFUSED, "not_root")
            ops = PosixOps()
            try:
                data = ops.read_root_file(argv[2], schema.MAX_PLAN_BYTES)
                if sha256_hex(data) != argv[4]:
                    raise Refusal(EXIT_REFUSED, "plan_digest_mismatch")
                runner = Runner(data, ops, production=True)
                return runner.cmd_timer_expire() if argv[0] == "--timer-expire" \
                    else runner.cmd_boot_cleanup()
            except Exception:
                fail_closed(ops)
                raise
            finally:
                flush_notes(ops)
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    except Refusal as exc:
        return _end(f"refuse {exc.reason}", exc.code)
    except schema.PlanError as exc:
        return _end(f"refuse plan: {exc}", EXIT_REFUSED)
    except Exception as exc:  # the grant is already removed
        return _end(f"refuse internal: {error_name(exc)}", EXIT_REFUSED)


if __name__ == "__main__":
    sys.exit(main())
