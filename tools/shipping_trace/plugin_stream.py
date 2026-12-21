"""Ordered observations from the read-only QEMU TCG plugin, for one launch only.

`launch` verifies the pinned QEMU and plugin bytes, starts QEMU with a fresh nonce and reads
the stream that this process's own QEMU writes. No caller can name a stream file.
`PluginRemote` has the interface of `rsp.RSP`, so the unchanged `Trace` and `verifier.History`
judge the same ordered observations. A register or byte the plugin did not capture refuses.
"""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import struct
import subprocess
import sys
import time

import record
from rsp import REGS, Refused, private_directory, require
import symbols
from symbols import HOOKS, LAYOUT, MARKERS

ABI = 7
MAGIC = b"ARXTR01\0"
FORMAT = 1
HEADER = struct.Struct("<8sII16s32s32s")
FRAME = struct.Struct("<QIIQ")
TRAILER = struct.Struct("<QIIQ")
KINDS = (*HOOKS, *MARKERS)
FATAL, END = 0x100, 0x200
FATALS = dict(enumerate(("buffer overflow", "record bound", "guest memory read", "register read",
                         "unexpected vCPU", "hook inside an instruction", "tracking table bound",
                         "invalid guest pointer", "hook before start_kernel", "translation",
                         "stream write"), 1))
# A 64-bit guest under NNP must never reach the compat entries, so nothing translates them.
# Every other kernel hook runs in each complete trace.
UNREACHED = ("int80", "fast32")
REQUIRED = sum(1 << i for i, name in enumerate(HOOKS) if name not in UNREACHED)
PAYLOAD_LIMIT = (4 << 20) + 4096
RING = 256 << 20
BUDGET = 3600
STREAM, PLUGIN, LOG = "stream", "plugin.so", "qemu.log"
SOURCE = Path(__file__).resolve().parent / "plugin" / "shipping_trace_plugin.c"
PINS = ("source", "plugin", "qemu_plugin_h", "glib_h", "glibconfig_h", "gcc", "ld", "qemu")
PINS_KIND = "shipping-trace-plugin-pins"
FIXED = ("-accel", "tcg,tb-size=512", "-cpu", "max,-la57", "-smp", "1", "-m", "4G", "-no-reboot",
         "-monitor", "none")
# Audited media and devices only. The observer owns every option that changes the CPU,
# memory size, accelerator, clock, debug stub, plugins or reset state.
FLAGS = ("-no-reboot", "-no-user-config", "-nodefaults")
OPTIONS = ("-kernel", "-initrd", "-append", "-drive", "-blockdev", "-device", "-netdev", "-nic",
           "-display", "-serial", "-chardev", "-object", "-L", "-bios", "-machine", "-rtc", "-vga",
           "-uuid", "-smbios", "-monitor")
# These options can also open a QEMU monitor or write guest memory (`-serial mon:...`,
# `-object monitor-hmp`, `-display spice-app`, `-device loader`), so their values are listed.
SERIAL = re.compile("none|null|stdio|file:[^,]+")
DEVICES = ("virtio-blk-pci", "virtio-rng-pci", "virtio-serial-pci", "virtconsole", "virtserialport",
           "virtio-net-pci", "isa-debug-exit", "pvpanic")
OBJECTS = ("rng-random", "rng-builtin")


class Registers(dict):
    def __missing__(self, key):
        raise Refused("uncaptured register")


class PluginRemote:
    """The `rsp.RSP` interface over one framed stream. `source` supplies `exact(n)`, which
    returns n bytes or refuses, and `finish()`, which ends QEMU and returns the last bytes."""

    def __init__(self, source, nonce, manifest_sha256, qemu_sha256, manifest):
        require(len(nonce) == 16 and any(nonce), "stream nonce")
        self.source = source
        self.expected = (MAGIC, FORMAT, ABI, nonce, record.hex_pin(manifest_sha256),
                         record.hex_pin(qemu_sha256))
        self.m = manifest
        self.armed = set()
        self.seq = 0
        self.vaddr = None
        self.values = Registers()
        self.segments = []

    def start(self):
        seen = HEADER.unpack(self.source.exact(HEADER.size))
        for got, want, label in zip(seen, self.expected, (
                "stream magic", "stream version", "plugin ABI", "stream nonce", "stream manifest",
                "stream QEMU digest"), strict=True):
            require(got == want, label)

    def breakpoint(self, address, insert, hardware=False):
        (self.armed.add if insert else self.armed.discard)(address)

    def frame(self, exact):
        seq, kind, length, vaddr = FRAME.unpack(exact(FRAME.size))
        require(length <= PAYLOAD_LIMIT, "stream record bound")
        payload = exact(length)
        require(seq == self.seq, "stream sequence")
        if kind == FATAL:
            require(length == 8, "stream record")
            code, reserved = struct.unpack("<II", payload)
            require(not reserved, "stream record")
            raise Refused("observer fatal: " + FATALS.get(code, "unknown"))
        return kind, vaddr, payload

    def resume(self):
        kind, vaddr, payload = self.frame(self.source.exact)
        require(kind != END, "observation ended early")
        require(1 <= kind <= len(KINDS), "stream record")
        self.seq += 1
        name = KINDS[kind - 1]
        if name in MARKERS:
            # The label must be the one `Trace` armed at this address.
            offsets = self.m["markers"]
            require(all(vaddr - offsets[name] + offset in self.armed for offset in offsets.values()),
                    "stream marker address")
        else:
            require(vaddr == self.m["symbols"][name], "stream hook address")
        self.vaddr = vaddr
        self.decode(payload)

    def decode(self, payload):
        require(len(payload) >= 8, "stream record")
        mask, count = struct.unpack_from("<II", payload)
        require(not mask >> (len(REGS) - 1), "stream record")  # rip is never captured
        names = [name for i, name in enumerate(REGS) if mask >> i & 1]
        at = 8 + 8 * len(names)
        require(at <= len(payload), "stream record")
        self.values = Registers(zip(names, struct.unpack_from(f"<{len(names)}Q", payload, 8)))
        self.values["ip"] = self.vaddr
        segments = []
        for _ in range(count):
            require(at + 12 <= len(payload), "stream record")
            address, size = struct.unpack_from("<QI", payload, at)
            at += 12
            require(0 < size <= len(payload) - at and address <= (1 << 64) - size, "stream record")
            segments.append((address, payload[at:at + size]))
            at += size
        require(at == len(payload), "stream record")
        self.segments = segments

    def registers(self):
        return self.values

    def read(self, address, size):
        for start, data in self.segments:
            offset = address - start
            if 0 <= offset and size > 0 and offset + size <= len(data):
                return data[offset:offset + size]
        raise Refused("uncaptured guest memory")

    def step_over(self, pc):
        """Adjacent hooks each have their own record, so no step can hide one."""

    def request(self, command):
        """End of observation. Only a complete, cleanly closed stream of this launch passes."""
        require(command == "D", "unsupported request")
        rest = memoryview(self.source.finish())

        def exact(size):
            nonlocal rest
            require(len(rest) >= size, "truncated stream or missing trailer")
            data, rest = bytes(rest[:size]), rest[size:]
            return data

        kind, vaddr, payload = self.frame(exact)
        require(kind == END and not vaddr and len(payload) == TRAILER.size, "missing trailer")
        events, hooks, clean, fatal = TRAILER.unpack(payload)
        require(events == self.seq and clean == 1 and fatal == 0, "incomplete stream")
        require(not hooks >> len(KINDS) and hooks & REQUIRED == REQUIRED, "untranslated kernel hook")
        require(not rest, "trailing stream bytes")
        return b"OK"


class Live:
    """Reads the stream while its own QEMU is still writing it."""

    def __init__(self, fd, process, budget=BUDGET):
        self.fd, self.process = fd, process
        self.deadline = time.monotonic() + budget
        self.buffer, self.at = b"", 0

    def exact(self, size):
        while len(self.buffer) - self.at < size:
            # Look at the process first: bytes written before it exited are then all visible.
            ended = self.process.poll() is not None
            block = os.read(self.fd, 1 << 20)
            if block:
                self.buffer, self.at = self.buffer[self.at:] + block, 0
                continue
            require(not ended, "truncated stream or early QEMU exit")
            require(time.monotonic() < self.deadline, "session deadline")
            time.sleep(0.002)
        self.at += size
        return self.buffer[self.at - size:self.at]

    def finish(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        try:
            code = self.process.wait(60)
        except subprocess.TimeoutExpired:
            raise Refused("QEMU did not stop") from None
        require(code == 0, "QEMU exit status")
        rest = [self.buffer[self.at:]]
        size = len(rest[0])
        while block := os.read(self.fd, 1 << 20):
            rest.append(block)
            size += len(block)
            require(size <= PAYLOAD_LIMIT, "trailing stream bytes")
        return b"".join(rest)


def load_pins(path, sha256):
    """The approved output of `build_plugin.py`, for this exact plugin source."""
    record.hex_pin(sha256)

    def parse(stream):
        try:
            pins = json.loads(stream.read(16385).decode("ascii"), object_pairs_hook=symbols.unique)
        except (UnicodeDecodeError, ValueError):
            raise Refused("plugin pins") from None
        return check_pins(pins)

    return symbols.checked_file(path, 16384, sha256, parse)


def check_pins(pins):
    symbols.exact(pins, ("version", "kind", "abi", "sha256"))
    require(pins["version"] == 1 and pins["kind"] == PINS_KIND and pins["abi"] == ABI, "plugin pins")
    symbols.exact(pins["sha256"], PINS)
    for value in pins["sha256"].values():
        record.hex_pin(value)
    require(pins["sha256"]["source"] == record.digest(SOURCE.read_bytes()), "plugin source digest")
    return pins["sha256"]


def text_segment(stream):
    """(file offset, virtual address, file size) of the first executable PT_LOAD."""
    stream.seek(0)
    header = struct.unpack("<16sHHIQQQIHHHHHH", stream.read(64))
    segments = []
    for index in range(header[10]):
        stream.seek(header[5] + 56 * index)
        tag, flags, offset, address, _, length, _, _ = struct.unpack("<II6Q", stream.read(56))
        if tag == 1 and flags & 1:
            segments.append((address, offset, length))
    require(segments, "no executable segment")
    address, offset, length = min(segments)
    return offset, address, length


def marker_codes(stream, manifest):
    """Runtime page offset and first instruction bytes of each marker in the pinned `arxd`.

    `mm.start_code` is the load bias plus the text segment's address. The bias is page
    aligned, but that address need not be, so it is part of the page offset."""
    offset, address, length = text_segment(stream)
    codes = {}
    for name, marker in manifest["markers"].items():
        require(marker < length, "marker outside the text segment")
        stream.seek(offset + marker)
        code = stream.read(min(16, length - marker))
        require(code, "marker bytes")
        codes[name] = (address + marker & 0xfff, code)
    return codes


def plugin_arguments(manifest, codes, stream, nonce, manifest_sha256, qemu_sha256, ring=RING):
    m = manifest
    files = m["files"]["arxd"]
    out = dict(stream=str(stream), nonce=nonce.hex(), manifest=manifest_sha256, qemu=qemu_sha256,
               ring=f"{ring:x}", regs_offset=f"{m['regs_offset']:x}",
               current_task=f"{m['symbols']['current_task']:x}", build_id=f"{m['symbols']['build_id']:x}",
               arxd=f"{files['dev']:x}:{files['ino']:x}:{files['size']:x}",
               service=record.ARGV[0][0].hex(), entry=record.ARGV[0][1].hex())
    for name in HOOKS:
        out["hook." + name] = f"{m['symbols'][name]:x}"
    for name in MARKERS:
        page, code = codes[name]
        out["marker." + name] = f"{m['markers'][name]:x}:{page:x}:{code.hex()}"
    for name, (reg, *steps) in m["operands"].items():
        out["operand." + name] = ":".join([reg, *(f"{step:x}" for step in steps)])
    for kind, fields in LAYOUT.items():
        for name in fields:
            out[f"offset.{kind}.{name}"] = f"{m['offsets'][kind][name]:x}"
    return [f"{key}={value}" for key, value in out.items()]


def named(value, key, allowed):
    """`value` starts with a listed name, and no later property replaces that name."""
    name, *properties = value.split(",")
    return name in allowed and all(item.split("=")[0] != key for item in properties)


def guest_arguments(arguments):
    """Refuse every option outside the reviewed set."""
    seen, rest = {}, list(arguments)
    while rest:
        option = rest.pop(0)
        if option in FLAGS:
            continue
        require(option in OPTIONS and rest, "guest option")
        value = rest.pop(0)
        seen.setdefault(option, []).append(value)
        require(value and "\0" not in value, "guest option")
        require(option not in ("-monitor", "-display") or value == "none", "guest option")
        require(option != "-serial" or SERIAL.fullmatch(value), "guest option")
        require(option != "-device" or named(value, "driver", DEVICES), "guest option")
        require(option != "-object" or named(value, "qom-type", OBJECTS), "guest option")
        require(option != "-machine" or not re.search("accel|smp|cpu|mem", value), "guest option")
    require(len(seen.get("-kernel", ())) == 1 and len(seen.get("-append", ())) == 1
            and "nokaslr" in seen["-append"][0].split(" "), "guest kernel command line")
    return list(arguments)


def command(plugin, arguments, guest):
    def escape(value):
        return value.replace(",", ",,")

    spec = ",".join(["file=" + escape(str(plugin)), *map(escape, arguments)])
    return ["qemu-system-x86_64", *FIXED, "-plugin", spec, *guest_arguments(guest)]


def pinned_bytes(path, limit, sha256, label):
    try:
        return symbols.checked_file(path, limit, sha256, lambda f: f.read(limit + 1))
    except OSError:
        raise Refused(label) from None
    except Refused as exc:
        raise Refused(label if str(exc) == "input SHA-256" else str(exc)) from None


def pinned_program(path, sha256):
    """An open descriptor of the exact QEMU bytes. It is the file that will be executed."""
    require(path.is_absolute() and ".." not in path.parts, "absolute file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 1 << 30, "input size")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(fd)
        require(digest == sha256 and after.st_ctime_ns == before.st_ctime_ns, "QEMU digest")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_stream(directory, process, wait=60):
    deadline = time.monotonic() + wait
    while True:
        ended = process.poll() is not None
        try:
            fd = os.open(STREAM, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            break
        except FileNotFoundError:
            require(not ended, "plugin load failure or early QEMU exit")
            require(time.monotonic() < deadline, "plugin did not start")
            time.sleep(0.01)
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600):
        os.close(fd)
        raise Refused("stream privacy")
    return fd


@contextmanager
def launch(args, manifest, guest):
    """Run the pinned QEMU once. Every digest is checked before it starts."""
    require(sys.platform == "linux", "Linux observer required")
    pins = load_pins(args.plugin_pins, args.plugin_pins_sha256)
    plugin = pinned_bytes(args.plugin, 16 << 20, pins["plugin"], "plugin digest")
    codes = symbols.checked_file(args.arxd, manifest["files"]["arxd"]["size"], manifest["pins"]["arxd"],
                                 lambda f: marker_codes(f, manifest))
    nonce = secrets.token_bytes(16)
    name = "trace-" + nonce.hex()
    path = args.output / name
    argv = command(path / PLUGIN, plugin_arguments(manifest, codes, path / STREAM, nonce,
                                                   args.manifest_sha256, pins["qemu"]), guest)
    program = pinned_program(args.qemu, pins["qemu"])
    parent = directory = fd = process = None
    try:
        parent = private_directory(args.output)
        os.mkdir(name, 0o700, dir_fd=parent)
        directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        info = os.fstat(directory)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "directory privacy")

        def create(leaf):
            return os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                           dir_fd=directory)

        # QEMU loads these verified bytes, not the caller's path.
        with os.fdopen(create(PLUGIN), "wb") as out:
            out.write(plugin)
        with os.fdopen(create(LOG), "wb") as log:
            process = subprocess.Popen(argv, executable=f"/proc/self/fd/{program}", pass_fds=(program,),
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       env={"LC_ALL": "C", "PATH": "/usr/bin"}, start_new_session=True,
                                       umask=0o077)
        fd = open_stream(directory, process)
        yield PluginRemote(Live(fd, process), nonce, args.manifest_sha256, pins["qemu"], manifest)
        require(process.poll() == 0, "QEMU exit status")
        # The raw stream holds guest memory and has no further use after a complete run.
        for leaf in (STREAM, PLUGIN, LOG):
            os.unlink(leaf, dir_fd=directory)
        os.rmdir(name, dir_fd=parent)
    finally:
        if process and process.poll() is None:
            process.kill()
            process.wait()
        for handle in (fd, directory, parent, program):
            if handle is not None:
                os.close(handle)
