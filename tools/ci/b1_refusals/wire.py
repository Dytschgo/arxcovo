"""Pure encoders the privileged B1 harness speaks (ADR 0101 D2-2 C2).

Everything here is a byte-exact mirror of `arxcovo_b1::protocol` and
`arxcovo_b1::manager`: records 1-5, the stage-one transcript, the launch
closure, the unit definition digest, the release manifest, the minimal D-Bus
wire PID 1 answers B1 with, classic-BPF seccomp programs, and the `/proc`
status facts the harness reads back. No I/O, so the offline tests cover it.
"""

import hashlib
import struct

MAGIC = b"ARXL"
VERSION = 1
HEADER = 8
ABI = b"--unit-abi=d2-2"
ATTESTOR_ARGV = (b"arxcovo-b1", ABI)
ACTOR_ARGV = (b"arxd", b"b1-actor", ABI)
CLOCK_MONOTONIC = 1
B1_START = 0x1C1
B1_REGISTERING = 0x1C0
UNIT_PATH = "/etc/systemd/system/arxd.service"
DROPIN_PATH = "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf"

ACTIVATION_LEN = 16 * 4 + 32 * 5 + 4 * 5 + 8 * 2 + 16 + 16 * 4 + 24
LENGTHS = {1: HEADER + 32, 2: HEADER + 64 + ACTIVATION_LEN, 3: HEADER + 32 + 16 + 32 + 32, 4: HEADER + 32 + 16 + 8,
           5: HEADER + 32}


def header(kind):
    return MAGIC + bytes([VERSION, kind, 0, 0])


def body(record, kind):
    """The body of exactly one `kind` record, or None."""
    if len(record) != LENGTHS[kind] or record[:HEADER] != header(kind):
        return None
    return record[HEADER:]


def sha256(data):
    return hashlib.sha256(data).digest()


class Activation:
    FIELDS = ("launch_id", "invocation", "boot", "installation", "release", "unit_definition", "arxd", "b1",
              "closure", "owner", "supervisor_pid", "child_pid", "clock", "supervisor_start", "deadline_ms",
              "supervisor_image", "namespaces", "leaf")

    def __init__(self, **fields):
        missing = set(self.FIELDS) - set(fields)
        if missing or set(fields) - set(self.FIELDS):
            raise ValueError(f"activation fields {sorted(missing)}")
        self.__dict__.update(fields)

    def encode(self):
        out = b"".join((self.launch_id, self.invocation, self.boot, self.installation, self.release,
                        self.unit_definition, self.arxd, self.b1, self.closure))
        out += struct.pack("<5I", self.owner[0], self.owner[1], self.supervisor_pid, self.child_pid, self.clock)
        out += struct.pack("<4Q", self.supervisor_start, self.deadline_ms, *self.supervisor_image)
        for dev, ino in self.namespaces:
            out += struct.pack("<2Q", dev, ino)
        out += struct.pack("<3Q", *self.leaf)
        if len(out) != ACTIVATION_LEN:
            raise ValueError("activation length")
        return out


def supervisor_attest(echo, challenge, activation):
    return header(2) + echo + challenge + activation.encode()


def b1_attest(record):
    """Record 3 as `(echo, launch_id, transcript, arxd)`, or None."""
    b = body(record, 3)
    return None if b is None else (b[:32], b[32:48], b[48:80], b[80:112])


def go(transcript, launch_id, child_start):
    return header(4) + transcript + launch_id + struct.pack("<Q", child_start)


def actor_hello(nonce):
    """Record 5 (`ActorHello`): Role 4's first record, as the owner, after the held exec."""
    return header(5) + nonce


def actor_hello_nonce(record):
    """Record 5's nonce when it is one well-formed record 5 the supervisor accepts as a
    body: nonzero and never stage one's hello nonce (`registration::stage_two`); else None."""
    b = body(record, 5)
    return b if b is not None and b != bytes(32) else None


PT_INTERP, PT_DYNAMIC = 3, 2


def program_headers(image):
    """The ELF64 little-endian program header types of `image`, or None for anything else."""
    if len(image) < 64 or image[:4] != b"\x7fELF" or image[4] != 2 or image[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", image, 32)
    phentsize, phnum = struct.unpack_from("<HH", image, 54)
    if phentsize < 4 or phoff + phentsize * phnum > len(image):
        return None
    return [struct.unpack_from("<I", image, phoff + i * phentsize)[0] for i in range(phnum)]


def dynamic_loader_elf(image):
    """A dynamically linked ELF: it names a program interpreter (`PT_INTERP`)."""
    headers = program_headers(image)
    return headers is not None and PT_INTERP in headers


class Transcript:
    def __init__(self):
        self.hash = hashlib.sha256(b"arxcovo/launch-registration/stage-one/v1\0")

    def absorb(self, record):
        self.hash.update(struct.pack("<Q", len(record)))
        self.hash.update(record)

    def digest(self):
        return self.hash.copy().digest()


def launch_closure(b1, arxd):
    def role(number, image, argv):
        out = bytes([number]) + image + bytes([len(argv)])
        for arg in argv:
            out += struct.pack(">H", len(arg)) + arg
        return out + b"\0"
    return sha256(b"arxcovo/launch-closure/v3\0" + role(3, b1, ATTESTOR_ARGV) + role(4, arxd, ACTOR_ARGV))


def unit_definition(unit, dropin):
    h = hashlib.sha256()
    for part in (b"unit", b"arxd.service", unit, DROPIN_PATH.encode(), dropin):
        h.update(struct.pack("<Q", len(part)))
        h.update(part)
    return h.digest()


def manifest(b1, lookup, arxd):
    return b"".join(f"{d.hex()}  {name}\n".encode() for d, name in ((b1, "arxcovo-b1"), (lookup, "arx-lookup"), (arxd, "arxd")))


def boot_id(text):
    """`/proc/sys/kernel/random/boot_id` as 16 bytes."""
    digits = text.strip().replace("-", "")
    if len(digits) != 32 or digits != digits.lower():
        raise ValueError("boot ID")
    return bytes.fromhex(digits)


def start_ticks(stat):
    return int(stat.rsplit(")", 1)[1].split()[19])


# ---------------------------------------------------------------------------
# The minimal D-Bus wire of PID 1's private socket.

METHOD_CALL, METHOD_RETURN, ERROR = 1, 2, 3
UNIT_OBJECT = "/org/freedesktop/systemd1/unit/arxd_2eservice"


class Out:
    def __init__(self, data=b""):
        self.data = bytearray(data)

    def align(self, to):
        while len(self.data) % to:
            self.data.append(0)

    def u32(self, value):
        self.align(4)
        self.data += struct.pack("<I", value)

    def string(self, value):
        raw = value.encode()
        self.u32(len(raw))
        self.data += raw + b"\0"

    def signature(self, value):
        self.data += bytes([len(value)]) + value.encode() + b"\0"

    def field(self, code, sig, write):
        self.align(8)
        self.data.append(code)
        self.signature(sig)
        write(self)


def message(kind, serial, fields, body_bytes=b""):
    out = Out(bytes([ord("l"), kind, 0, 1]))
    out.u32(len(body_bytes))
    out.u32(serial)
    out.u32(0)
    start = len(out.data)
    for code, sig, write in fields:
        out.field(code, sig, write)
    out.data[12:16] = struct.pack("<I", len(out.data) - start)
    out.align(8)
    return bytes(out.data) + body_bytes


def method_return(serial, reply_serial, signature, body_bytes):
    return message(METHOD_RETURN, serial, [(5, "u", lambda o: o.u32(reply_serial)),
                                           (8, "g", lambda o: o.signature(signature))], body_bytes)


def error(serial, reply_serial, name="org.freedesktop.DBus.Error.Failed"):
    return message(ERROR, serial, [(4, "s", lambda o: o.string(name)), (5, "u", lambda o: o.u32(reply_serial))])


def call(serial, path, interface, member, args):
    """The mirror of `manager::call`: `args` are `("s", text)` or `("h", index)`."""
    b = Out()
    for kind, value in args:
        b.string(value) if kind == "s" else b.u32(value)
    sig = "".join(kind for kind, _ in args)
    fields = [(1, "o", lambda o: o.string(path)), (2, "s", lambda o: o.string(interface)),
              (3, "s", lambda o: o.string(member))]
    if sig:
        fields.append((8, "g", lambda o: o.signature(sig)))
    fds = sum(1 for kind, _ in args if kind == "h")
    if fds:
        fields.append((9, "u", lambda o: o.u32(fds)))
    return message(METHOD_CALL, serial, fields, bytes(b.data))


def osay(path, unit, invocation):
    b = Out()
    b.string(path)
    b.string(unit)
    b.u32(len(invocation))
    b.data += invocation
    return bytes(b.data)


def variant(sig, value):
    b = Out()
    b.signature(sig)
    if sig == "u":
        b.u32(value)
    elif sig == "b":
        b.u32(1 if value else 0)
    elif sig in ("s", "o"):
        b.string(value)
    elif sig == "ay":
        b.u32(len(value))
        b.data += value
    elif sig == "as":
        b.u32(0)
        at = len(b.data)
        for item in value:
            b.string(item)
        b.data[at - 4:at] = struct.pack("<I", len(b.data) - at)
    else:
        raise ValueError(sig)
    return bytes(b.data)


def message_len(prefix):
    if len(prefix) < 16:
        return None
    if prefix[0] != ord("l") or prefix[3] != 1:
        raise ValueError("D-Bus endianness or version")
    body_len, _, fields = struct.unpack_from("<III", prefix, 4)
    return -(-(16 + fields) // 8) * 8 + body_len


def parse(data):
    """One whole message as `(kind, serial, fields, body)`; fields map code to value."""
    kind = data[1]
    _, serial, flen = struct.unpack_from("<III", data, 4)
    fields, at, end = {}, 16, 16 + flen

    def align(n):
        nonlocal at
        at = -(-at // n) * n

    while at < end:
        align(8)
        code = data[at]
        n = data[at + 1]
        sig = data[at + 2:at + 2 + n].decode()
        at += n + 3
        if sig in ("s", "o"):
            align(4)
            (n,) = struct.unpack_from("<I", data, at)
            fields[code] = data[at + 4:at + 4 + n].decode()
            at += 4 + n + 1
        elif sig == "g":
            n = data[at]
            fields[code] = data[at + 1:at + 1 + n].decode()
            at += n + 2
        elif sig == "u":
            align(4)
            (fields[code],) = struct.unpack_from("<I", data, at)
            at += 4
        else:
            raise ValueError(f"field signature {sig}")
    return kind, serial, fields, data[-(-end // 8) * 8:]


def call_args(signature, data):
    """The `h` and `s` arguments of a parsed call body."""
    out, at = [], 0
    for kind in signature:
        at = -(-at // 4) * 4
        (value,) = struct.unpack_from("<I", data, at)
        if kind == "h":
            out.append(value)
            at += 4
        elif kind == "s":
            out.append(data[at + 4:at + 4 + value].decode())
            at += 4 + value + 1
        else:
            raise ValueError(kind)
    return out


# ---------------------------------------------------------------------------
# Classic BPF seccomp programs.

LD_ABS, JEQ, RET = 0x20, 0x15, 0x06
NR, ARCH = 0, 4
AUDIT_ARCH_X86_64 = 0xC000003E
KILL_PROCESS, ALLOW, ERRNO = 0x80000000, 0x7FFF0000, 0x00050000
SYS = {"setgroups": 116, "setresuid": 117, "setresgid": 119, "capset": 126, "prctl": 157, "execveat": 322}


def insn(code, k, jt=0, jf=0):
    return struct.pack("<HBBI", code, jt, jf, k)


def program(rules):
    """`rules`: `(syscall, {arg index: low 32 bits}, errno)`; `errno` 0 fakes success.
    Other architectures kill the process; everything unmatched is allowed."""
    out = [insn(LD_ABS, ARCH), insn(JEQ, AUDIT_ARCH_X86_64, 1, 0), insn(RET, KILL_PROCESS)]
    for name, args, errno in rules:
        tests = [(NR, SYS[name])] + [(16 + 8 * index, value) for index, value in sorted(args.items())]
        block = []
        for offset, value in tests:
            block.append([insn(LD_ABS, offset), None, value])
        size = 2 * len(block) + 1
        for i, item in enumerate(block):
            remaining = size - (2 * i + 2)
            item[1] = insn(JEQ, item[2], 0, remaining)
        for load, jump, _ in block:
            out += [load, jump]
        out.append(insn(RET, ERRNO | errno))
    out.append(insn(RET, ALLOW))
    return out


# ---------------------------------------------------------------------------
# `/proc/<pid>/status` facts.

def status_facts(text):
    """`Uid`, `Gid` (four IDs), `Groups`, the five capability masks and `NoNewPrivs`."""
    facts = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if key in ("Uid", "Gid"):
            facts[key] = tuple(int(v) for v in value.split())
        elif key == "Groups":
            facts[key] = tuple(int(v) for v in value.split())
        elif key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            facts[key] = int(value, 16)
        elif key in ("NoNewPrivs", "Seccomp", "Threads"):
            facts[key] = int(value)
    return facts
