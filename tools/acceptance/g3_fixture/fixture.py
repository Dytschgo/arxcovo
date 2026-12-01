"""Disposable open-minimal fixture responder for the process-bound virtio port."""

import contextlib
import hashlib
import json
import os
import stat
import struct
import time

from probes import ProbeError, Probes

PROFILE = "/etc/arxcovo/open-minimal-fixture.json"
MODE = "/sys/firmware/qemu_fw_cfg/by_name/opt/arxcovo/open-minimal-fixture/raw"
PORT = "/dev/virtio-ports/org.arxcovo.agent.0"
MAX_FRAME = 4096
MAX_ROWS = 128


def require(ok):
    if not ok:
        raise ProbeError()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_exact(stream, size):
    buf = bytearray()
    while len(buf) < size:
        part = stream.read(size - len(buf))
        require(part)
        buf.extend(part)
    return bytes(buf)


def read_message(stream):
    first = stream.read(1)
    if not first:
        return None
    size = struct.unpack(">I", first + read_exact(stream, 3))[0]
    require(0 < size <= MAX_FRAME - 4)
    return json.loads(read_exact(stream, size).decode("utf-8"), object_pairs_hook=unique)


def write_message(stream, reply):
    data = json.dumps(reply, separators=(",", ":")).encode("ascii")
    require(0 < len(data) <= MAX_FRAME - 4)
    stream.write(struct.pack(">I", len(data)) + data)
    stream.flush()


def octets(value, size):
    require(type(value) is list and len(value) == size and any(value)
            and all(type(byte) is int and 0 <= byte <= 255 for byte in value))
    return bytes(value)


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def message(raw):
    require(type(raw) is dict and raw.keys() == {"type", "attempt", "probe", "budget_ms"}
            and raw["type"] == "FixtureProbe")
    attempt, probe = raw["attempt"], raw["probe"]
    require(type(attempt) is dict and attempt.keys() == {"binding", "index", "row_sha256", "tag"})
    require(type(probe) is dict and type(probe.get("verb")) is str)
    binding = attempt["binding"]
    require(type(binding) is dict and binding.keys() ==
            {"request_sha256", "run", "boot", "generation", "nonce", "window"})
    octets(binding["request_sha256"], 32)
    octets(binding["run"], 16)
    octets(binding["boot"], 16)
    nonce = octets(binding["nonce"], 16)
    tag = octets(attempt["tag"], 16)
    require(nonce != tag)
    integer(binding["generation"], 1, (1 << 64) - 1)
    window = binding["window"]
    require(type(window) is list and len(window) == 2)
    integer(window[0], 0, (1 << 64) - 1)
    integer(window[1], window[0] + 1, (1 << 64) - 1)
    octets(attempt["row_sha256"], 32)
    integer(attempt["index"], 0, MAX_ROWS - 1)
    budget = integer(raw["budget_ms"], 1, 10_000)
    return attempt, probe, tag, nonce, budget


def serve(stream, rows, operation):
    seen = set()
    session = None
    last_regular = last_drift = -1
    while (raw := read_message(stream)) is not None:
        attempt, probe, tag, nonce, budget = message(raw)
        index = attempt["index"]
        row = rows.get(index)
        require(row is not None and row["row_sha256"] == attempt["row_sha256"]
                and row["probe"] == probe and index not in seen)
        binding = attempt["binding"]
        if session is None:
            session = binding
        require(binding == session)
        if probe["verb"] == "Drift":
            require(last_drift < index)
            last_drift = index
        else:
            require(last_drift == -1 and last_regular < index)
            last_regular = index
        seen.add(index)
        deadline = time.monotonic() + budget / 1000
        outcome = operation(probe, tag, nonce, deadline)
        require(time.monotonic() < deadline)
        write_message(stream, {"type": "FixtureAttempt", "attempt": attempt, "outcome": outcome})


def held_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
        value = stream.read(limit + 1)
        require(0 < len(value) <= limit)
        return value


@contextlib.contextmanager
def fixture_port():
    device = os.path.realpath(PORT)
    require(os.path.dirname(device) == "/dev")
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY
    with os.fdopen(os.open(device, flags), "r+b", buffering=0) as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISCHR(info.st_mode))
        sysfs = f"/sys/dev/char/{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        require(os.path.realpath(f"{sysfs}/subsystem") == "/sys/class/virtio-ports")
        require(held_file(f"{sysfs}/name", 128) == b"org.arxcovo.agent.0\n")
        yield stream


def main():
    try:
        require(os.geteuid() == 0)
        profile = held_file(PROFILE, 16_384)
        mode = held_file(MODE, 128).removesuffix(b"\0")
        require(mode == b"open-minimal-fixture-v1:" + hashlib.sha256(profile).hexdigest().encode())
        rows = json.loads(profile, object_pairs_hook=unique)["fixture"]["rows"]
        require(type(rows) is list and 0 < len(rows) <= MAX_ROWS)
        table = {}
        for row in rows:
            require(type(row) is dict and row.keys() == {"index", "row_sha256", "probe"})
            index = integer(row["index"], 0, MAX_ROWS - 1)
            require(index not in table)
            octets(row["row_sha256"], 32)
            table[index] = row
        with fixture_port() as channel, Probes() as probes:
            serve(channel, table, probes.run)
    except (KeyError, OSError, ValueError, ProbeError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

