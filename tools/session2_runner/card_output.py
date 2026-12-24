#!/usr/bin/python3
"""Consumer side of the Session 2 card output copy. Runs without root.

PROPOSED, NOT APPROVED: the ADR 0093 amendment change that lets `next` copy a
card's log to its standard output is the owner's decision and has not been
made. See README.md, "Card output copy".

`next` (session2_runner.py, root) writes, after the card, one frame:

    session2-output-begin card=.. log=.. result=.. status=.. log_bytes=.. copied=.. sha256=..
    <the copied bytes, relayed line by line: a line starting with
     `session2-output-` or `\\` gets one more `\\` in front>
    session2-output-end <the same fields>

The `--check` output printed before it is stuffed the same way, so the only
lines in `next`'s stdout that start with `session2-output-` are the two the
runner writes. A cut stream therefore never ends in a frame line it did not
write, whatever the card printed.

    card_output.py NEXT_STDOUT EXIT_STATUS OUT

writes the card's whole output to OUT (replaced; mode 0600 set on the
descriptor where the OS has `fchmod`) and exits 0 when EXIT_STATUS is 0 and
the copy is complete. A refusal first tries to remove OUT and then exits 1; a
usage error touches no file and exits 64. What it says on stderr is best
effort: a closed stderr changes neither the cleanup nor the exit status. The
one rule for the consumer is the exit status: a value is usable only when it
is 0. An interrupted run (a signal, a kill) does not exit 0, but it can leave
its temporary file `OUT.partial.<pid>` and an OUT, old or new, behind.

Everything here is **unverified on real hardware**.
"""

import hashlib
import os
import sys

FRAME_PREFIX = b"session2-output-"
FRAME_BEGIN = FRAME_PREFIX + b"begin"
FRAME_END = FRAME_PREFIX + b"end"
ESCAPE = b"\\"
MAX_CARD_OUTPUT = 1024 * 1024  # the runner's cap on copied bytes
MAX_STREAM = 8 * 1024 * 1024  # what this reads of `next`'s stdout, at most
FRAME_KEYS = ("card", "log", "result", "status", "log_bytes", "copied", "sha256")
STATUSES = ("complete", "truncated_tail", "writers_live", "custody", "changed", "unreadable")
# the exit codes `next` can return after it launched a card: 0, card failed,
# timeout, expired, revoke incomplete (session2_runner.EXIT_*)
LAUNCHED_EXIT_CODES = (0, 71, 72, 73, 76)
NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
HEX = frozenset("0123456789abcdef")


def _fields(line, word):
    """The raw field bytes and the fields of one frame line, strictly: the
    keys exactly as FRAME_KEYS, in order, once each, with checked values."""
    if not line.startswith(word + b" "):
        raise ValueError("frame_line")
    raw = line[len(word) + 1:]
    items = raw.split(b" ")
    if len(items) != len(FRAME_KEYS):
        raise ValueError("frame_fields")
    fields = {}
    for key, item in zip(FRAME_KEYS, items):
        name, sep, value = item.partition(b"=")
        try:
            name, value = name.decode("ascii"), value.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("frame_fields") from None
        if name != key or not sep or not value:
            raise ValueError("frame_fields")
        fields[key] = value
    if not (set(fields["card"]) <= NAME_CHARS and set(fields["log"]) <= NAME_CHARS):
        raise ValueError("frame_fields")
    if not fields["result"].isdigit() or int(fields["result"]) not in LAUNCHED_EXIT_CODES:
        raise ValueError("result_not_from_a_card")
    if fields["status"] not in STATUSES:
        raise ValueError("frame_status")
    if not fields["copied"].isdigit() or int(fields["copied"]) > MAX_CARD_OUTPUT:
        raise ValueError("over_cap")
    if not (fields["log_bytes"].isdigit() or fields["log_bytes"] == "-"):
        raise ValueError("frame_fields")
    digest = fields["sha256"]
    if digest != "-" and not (len(digest) == 64 and set(digest) <= HEX):
        raise ValueError("frame_fields")
    return raw, fields


def parse_output_frame(stdout):
    """(fields, content) of the frame that ends `next`'s standard output, or
    ValueError naming what is wrong. Fields are not yet trusted as complete:
    use `complete_card_output` for a hand-off value."""
    if not stdout.endswith(b"\n"):
        raise ValueError("no_trailer")
    lines = stdout[:-1].split(b"\n")
    marks = [index for index, line in enumerate(lines) if line.startswith(FRAME_PREFIX)]
    if not marks or marks[-1] != len(lines) - 1 or not lines[-1].startswith(FRAME_END + b" "):
        raise ValueError("no_trailer")
    if len(marks) != 2 or not lines[marks[0]].startswith(FRAME_BEGIN + b" "):
        raise ValueError("frame_lines")
    raw, fields = _fields(lines[marks[0]], FRAME_BEGIN)
    if _fields(lines[-1], FRAME_END)[0] != raw:
        raise ValueError("header_mismatch")
    content = bytearray()
    for line in lines[marks[0] + 1:-1]:
        if line.startswith(ESCAPE):
            line = line[1:]
            if not line.startswith((FRAME_PREFIX, ESCAPE)):
                raise ValueError("bad_escape")
        content += line + b"\n"
    copied = int(fields["copied"])
    if len(content) == copied + 1:  # the last relayed line had no newline of its own
        del content[-1]
    if len(content) != copied:
        raise ValueError("length_mismatch")
    return fields, bytes(content)


def complete_card_output(stdout, exit_status):
    """The card's whole output, usable as a hand-off value, or ValueError.

    Requires: `next` exited 0, the frame parses and ends the stream, its
    `result` is 0, its status is `complete`, every byte of the log was copied
    and its SHA-256 matches."""
    if exit_status != 0:
        raise ValueError(f"exit_status_{exit_status}")
    fields, content = parse_output_frame(stdout)
    if fields["result"] != "0":
        raise ValueError("result_mismatch")
    if fields["status"] != "complete":
        raise ValueError(f"status_{fields['status']}")
    if (fields["log_bytes"] != str(len(content)) or fields["copied"] != str(len(content))
            or fields["sha256"] != hashlib.sha256(content).hexdigest()):
        raise ValueError("digest_mismatch")
    return content


def _exit_status(text):
    """The exit status as given by the shell: one to three ASCII digits."""
    if not 1 <= len(text) <= 3 or any(char not in "0123456789" for char in text):
        raise ValueError("exit_status")
    return int(text)


def _say(text):
    """Best effort: a closed or missing stderr changes nothing else."""
    try:
        if sys.stderr is not None:  # print(file=None) would write to stdout
            print(f"card_output: {text}", file=sys.stderr, flush=True)
    except Exception:
        pass


def _remove(path):
    """Try to remove `path`: None when it is gone, otherwise the error."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        return exc
    return None


def main(argv=None):
    """Exit 0 after writing the whole output to OUT; otherwise exit 1 (64 for
    a usage error, which touches no file). A refusal cleans up first and
    reports after: it tries to remove the temporary file, if this run made it,
    and OUT, then says on stderr, best effort, why it refused and what it could
    not remove. A value is usable only when this exits 0."""
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3:
        _say("usage: card_output.py NEXT_STDOUT EXIT_STATUS OUT")
        return 64
    stdout_path, status_text, out = argv
    partial = f"{out}.partial.{os.getpid()}"
    created = False
    try:
        status = _exit_status(status_text)
        with open(stdout_path, "rb") as handle:
            data = handle.read(MAX_STREAM + 1)
        if len(data) > MAX_STREAM:
            raise ValueError("stream_too_large")
        content = complete_card_output(data, status)
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_BINARY", 0), 0o600)  # an existing name is not ours
        created = True
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)  # whatever the umask
            view, done = memoryview(content), 0
            while done < len(content):
                done += os.write(fd, view[done:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(partial, out)
        created = False
        return 0
    except Exception as exc:
        # every cleanup step comes before the first message
        partial_error = _remove(partial) if created else None
        out_error = _remove(out)
        _say(f"refuse {exc}")
        if partial_error is not None:
            _say(f"the temporary file {partial} could not be removed ({partial_error}); "
                 "do not use it")
        if out_error is not None:
            _say(f"{out} could not be removed ({out_error}): it is still there and must not be used")
        return 1


if __name__ == "__main__":
    # not sys.exit: Python's flush at exit turns the status into 120 when stderr
    # is closed. `_say` has flushed, and nothing is written to stdout.
    os._exit(main())
