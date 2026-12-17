"""Resolve the release-specific user-space half of the shipping trace manifest.

Inputs are a reviewed base manifest (kernel symbols, layout, pins, files, owner, groups,
entry masks and the three kernel operands), a reviewed site plan, the exact pinned
`arxd` and `arxcovo-b1` release ELFs (release builds keep `.symtab`) and GNU objdump.
The output is the complete manifest: the four marker PCs, the P3 and registration
operands of the marker ABI, every reviewed syscall return site per role (including the
musl `SYS_exit` sites under `sites.worker["60"]` and the ACL writes 188/190) and the
worker birth bound. Every field fails closed, and the result passes `symbols.validate`
and `symbols.inspect_elf`. The independent reviewer still approves its SHA-256; this tool
resolves addresses and does not replace that review.

Inputs are read once, bounded, without following links. The pinned bytes are copied into
one kernel-sealed anonymous file per image (Linux memfd, no write, grow, shrink or further
seal change), and objdump and the ELF checks only ever read that descriptor.
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import record
from rsp import Refused, require
import symbols

ELF_LIMIT = 512 << 20
JSON_LIMIT = 65536
LISTING_LIMIT = 4 << 20
TOOL_TIMEOUT = 120
# An assembly function without `.size` (musl `__clone`, `__unmapself`) ends at the next
# symbol of its section, and only if that is this close.
ASM_LIMIT = 256
# `crates/arxd/src/service/trace_marker.rs`. Mangled Rust names, matched by identifier.
MARKER_SYMBOLS = {"handoff": "arxcovo_trace_handoff", "closed": "arxcovo_trace_closed",
                  "registered": "arxcovo_trace_registered", "p3": "arxcovo_trace_p3"}
# The marker functions are `extern "C"` and take every value by reference, so the System V
# argument registers hold user pointers at the function entry.
USER_OPERANDS = {"registered": ["di", 0], "actor_pid": ["di", 0], "launch_closure": ["si", 0],
                 "workload_policy": ["dx", 0], "network_policy": ["cx", 0],
                 "hierarchy_policy": ["r8", 0], "policy_generation": ["r9", 0]}
KERNEL_OPERANDS = ("capset_copy", "seccomp_copy", "filter_count")
RESOLVED = ("markers", "sites", "worker_births")
IMAGES = ("arxd", "arxcovo_b1")
ROLES = ("main", "ordinary", "worker", "child", "b1", "actor")
# Sites every qualifying release needs. Worker births add ordinary 56 and worker 60.
REQUIRED = {"main": {56, 125, 126, 317, 435}, "ordinary": {125, 126}, "child": {322},
            "b1": {116, 117, 119, 126, 157, 322}}
XATTR = (188, 190)
SELECT = ("all", "nr")
# Every thread birth (56) is musl's `__clone`, selected by its own syscall number.
CLONE_SITE = [{"symbol": "__clone", "select": "nr"}]
LINE = re.compile(r"\s*([0-9a-f]{1,16}):\s+(\S.*?)\s*")
PREFIXES = {"lock", "rep", "repz", "repe", "repnz", "repne", "notrack", "bnd", "data16",
            "addr32", "rex", "rex.w", "rex.W", "cs", "ds", "es", "fs", "gs", "ss"}
ACCUMULATOR = {"%rax", "%eax", "%ax", "%al", "%ah"}
IMMEDIATE = re.compile(r"\$(0x[0-9a-f]+|[0-9]+)")
TARGET = re.compile(r"([0-9a-f]+)(?:\s+<[^>]*>)?")
JUMP = re.compile(r"j[a-z]+|loop[a-z]*|jmpq?")
CALL = re.compile(r"call[lq]?")
# The accumulator survives only these proven non-writers of rax/eax/ax/al/ah. Every other
# instruction, including any not listed here, makes it unknown.
NOP = re.compile(r"nop[wlq]?|endbr64")
CHECK = re.compile(r"(test|cmp)[bwlq]?")  # flags only
PUSH = re.compile(r"push[wlq]?")
POP = re.compile(r"pop[wq]?")
BRANCH = re.compile(r"j(?!mp)[a-z]+")  # conditional, direct: writes only rip
# Plain moves and two-operand ALU forms write only their last operand (and flags).
WRITE = re.compile(r"(mov|and|or|xor|add|sub)[bwlq]?|movabs[bwlq]?|movz[bw][wlq]|movs[bwl][wlq]|lea[wlq]?")
GPR = {f"%{r}" for n in ("b", "c", "d") for r in (f"r{n}x", f"e{n}x", f"{n}x", f"{n}l", f"{n}h")}
GPR |= {f"%{r}" for n in ("si", "di", "bp", "sp") for r in (f"r{n}", f"e{n}", n, f"{n}l")}
GPR |= {f"%r{i}{w}" for i in range(8, 16) for w in ("", "d", "w", "b")}
MEMORY = re.compile(r"(%[cdefgs]s:)?(-?0x[0-9a-f]+|-?[0-9]+)?\((%[a-z0-9]+)?(,%[a-z0-9]+(,[1248])?)?\)")
SEALS = 1 | 2 | 4 | 8  # F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE
F_ADD_SEALS, F_GET_SEALS = 1033, 1034


@dataclass(frozen=True)
class Function:
    name: str
    value: int
    size: int
    section: int


@dataclass(frozen=True)
class Image:
    fd: int
    path: str
    data: bytes
    loads: tuple
    base: int
    sections: tuple
    addresses: tuple
    functions: tuple

    def bytes_at(self, vaddr, size):
        for va, filesz, offset, _ in self.loads:
            if va <= vaddr and vaddr + size <= va + filesz:
                return self.data[offset + vaddr - va:offset + vaddr - va + size]
        require(False, "address outside the file image")

    def executable(self, start, end):
        return any(flags & 1 and va <= start and end <= va + filesz
                   for va, filesz, _, flags in self.loads)


def parse_elf(fd, data):
    require(64 <= len(data) <= ELF_LIMIT, "ELF size")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    ident, kind, machine, _, _, phoff, shoff, _, _, phsize, phnum, shsize, shnum, shstrndx = header
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind == 3 and machine == 62
            and phsize == 56 and 0 < phnum <= 256 and shsize == 64 and 0 < shnum <= 4096
            and shstrndx < shnum, "release PIE profile")
    require(phoff + phnum * 56 <= len(data) and shoff + shnum * 64 <= len(data), "ELF tables")
    loads = []
    for index in range(phnum):
        tag, flags, offset, va, _, filesz, _, _ = struct.unpack_from("<II6Q", data, phoff + 56 * index)
        if tag == 1:
            require(offset + filesz <= len(data), "ELF segment")
            loads.append((va, filesz, offset, flags))
    executable = [va for va, filesz, _, flags in loads if flags & 1 and filesz]
    require(executable, "no executable segment")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
    tables = [s for s in sections if s[1] == 2]
    require(len(tables) == 1, "release symbol table (.symtab) missing or duplicated")
    _, _, _, _, offset, size, link, _, _, entsize = tables[0]
    require(entsize == 24 and size % 24 == 0 and offset + size <= len(data) and link < shnum
            and sections[link][1] == 3, "symbol table layout")
    strings = sections[link]
    require(strings[4] + strings[5] <= len(data), "string table")
    names = data[strings[4]:strings[4] + strings[5]]
    addresses, functions = [], []
    for at in range(offset + 24, offset + size, 24):
        name, info, _, shndx, value, length = struct.unpack_from("<IBBHQQ", data, at)
        if not 0 < shndx < shnum:  # undefined, absolute or common
            continue
        addresses.append((shndx, value, length))
        if info & 0xf != 2:  # STT_FUNC
            continue
        require(name < len(names), "symbol name")
        end = names.find(b"\0", name)
        require(end >= 0, "symbol name")
        functions.append(Function(names[name:end].decode("ascii", "replace"), value, length, shndx))
    return Image(fd, f"/proc/self/fd/{fd}", data, tuple(loads), min(executable),
                 tuple((s[1], s[2], s[3], s[5]) for s in sections), tuple(addresses), tuple(functions))


def extent(image, fn):
    """The provable code range of one function. A symbol without `.size` ends at the next
    symbol address in its own executable section, within `ASM_LIMIT` bytes."""
    _, flags, addr, size = image.sections[fn.section]
    require(flags & 4 and addr <= fn.value < addr + size, "symbol outside executable code")
    if fn.size:
        end = fn.value + fn.size
    else:
        later = [value for shndx, value, _ in image.addresses
                 if shndx == fn.section and value > fn.value]
        require(later and min(later) - fn.value <= ASM_LIMIT, "unbounded assembly symbol")
        end = min(later)
        require(not [value for shndx, value, length in image.addresses
                     if shndx == fn.section and length and value < fn.value < value + length],
                "ambiguous assembly symbol")
    require(end <= addr + size and image.executable(fn.value, end), "symbol outside executable code")
    return end


def rust_ident(name):
    # Legacy (`17h...E`) and v0 manglings both carry `<len><ident>`. A digit before the
    # length would make it part of a longer count, so it never matches.
    return re.compile(r"(?<![0-9])%d%s" % (len(name), re.escape(name)))


def function(image, entry):
    if "symbol" in entry:
        found = [f for f in image.functions if f.name == entry["symbol"]]
    else:
        pattern = rust_ident(entry["rust"])
        found = [f for f in image.functions if f.name.startswith(("_ZN", "_R"))
                 and pattern.search(f.name)]
    require(len(found) == 1, "plan symbol missing or ambiguous")
    return found[0], extent(image, found[0])


def listing(image, fn, end, objdump, runner):
    # objdump reads the sealed descriptor it inherits, never a path name.
    text = runner([str(objdump), "-d", "-w", "--no-show-raw-insn", "-M", "att",
                   f"--start-address=0x{fn.value:x}", f"--stop-address=0x{end:x}",
                   image.path], (image.fd,))
    require(type(text) is str and len(text) <= LISTING_LIMIT, "objdump listing")
    instructions = []
    for line in text.splitlines():
        match = LINE.fullmatch(line)
        if match:
            address = int(match.group(1), 16)
            require(fn.value <= address < end
                    and (not instructions or instructions[-1][0] < address), "objdump listing order")
            instructions.append((address, match.group(2)))
    require(instructions and instructions[0][0] == fn.value, "objdump listing")
    return instructions


def operands(text):
    parts, depth, current = [], 0, ""
    for ch in text:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def decode(text):
    words = text.split("#", 1)[0].split()
    while words and words[0] in PREFIXES:
        words = words[1:]
    require(words, "objdump instruction")
    return words[0], operands(" ".join(words[1:]))


def keeps(mnemonic, ops):
    """True only for an instruction proven not to write rax, eax, ax, al or ah."""
    if NOP.fullmatch(mnemonic):
        return True
    if CHECK.fullmatch(mnemonic) or PUSH.fullmatch(mnemonic):
        return 1 <= len(ops) <= 2
    if BRANCH.fullmatch(mnemonic):
        return len(ops) == 1 and TARGET.fullmatch(ops[0]) is not None
    if POP.fullmatch(mnemonic):
        return len(ops) == 1 and ops[0] in GPR
    if WRITE.fullmatch(mnemonic):
        return len(ops) == 2 and (ops[1] in GPR or MEMORY.fullmatch(ops[1]) is not None)
    return False


def step(eax, mnemonic, ops):
    """The accumulator after one instruction: a known value, or None once unknown. Only the
    reviewed loads set it, and only `keeps` instructions preserve it."""
    if (mnemonic in ("xor", "xorl", "xorq", "sub", "subl", "subq") and len(ops) == 2
            and ops[0] == ops[1] and ops[1] in ("%eax", "%rax")):
        return 0
    immediate = IMMEDIATE.fullmatch(ops[0]) if len(ops) == 2 else None
    if immediate and ops[1] in ACCUMULATOR:
        value = int(immediate.group(1), 0)
        if mnemonic in ("mov", "movl", "movq") and ops[1] in ("%eax", "%rax"):
            return value if value < 1 << 31 else None
        widths = {"%al": ("movb", 0xff, 0), "%ah": ("movb", 0xff, 8), "%ax": ("movw", 0xffff, 0)}
        if ops[1] in widths and mnemonic in ("mov", widths[ops[1]][0]):
            _, mask, shift = widths[ops[1]]
            if eax is None or value > mask:
                return None
            return eax & ~(mask << shift) | value << shift
        return None
    return eax if keeps(mnemonic, ops) else None


def accumulators(instructions, start, end):
    """Accumulator state before each instruction. Direct jump and call targets inside the
    range are joins, and their state is unknown; an indirect jump makes every state
    unprovable."""
    decoded = [decode(text) for _, text in instructions]
    joins, indirect = set(), False
    for mnemonic, ops in decoded:
        if JUMP.fullmatch(mnemonic) or CALL.fullmatch(mnemonic):
            target = TARGET.fullmatch(ops[0]) if len(ops) == 1 else None
            if target is None:
                indirect = indirect or JUMP.fullmatch(mnemonic) is not None
            elif start <= int(target.group(1), 16) < end:
                joins.add(int(target.group(1), 16))
    states, eax = [], None
    for (address, _), (mnemonic, ops) in zip(instructions, decoded):
        if address in joins:
            eax = None
        states.append(eax)
        eax = step(eax, mnemonic, ops)
    return states, decoded, indirect


def syscall_sites(image, fn, end, nr, select, objdump, runner):
    instructions = listing(image, fn, end, objdump, runner)
    states, decoded, indirect = accumulators(instructions, fn.value, end)
    require(select == "all" or not indirect, "indirect jump in reviewed symbol")
    sites = []
    for (address, _), (mnemonic, _), eax in zip(instructions, decoded, states):
        if mnemonic != "syscall":
            continue
        require(image.bytes_at(address, 2) == b"\x0f\x05", "syscall bytes")
        if select == "all" or eax == nr:
            sites.append(address + 2 - image.base)
    require(sites, "no reviewed syscall in plan symbol")
    return sites


def check_plan(plan):
    symbols.exact(plan, ("version", "worker_births", "sites"))
    require(plan["version"] == 1, "plan version")
    births = plan["worker_births"]
    symbols.exact(births, ("min", "max"))
    require(symbols.number(births["min"], 0, 256) <= symbols.number(births["max"], 0, 256),
            "worker birth bound")
    symbols.exact(plan["sites"], ROLES)
    for role, calls in plan["sites"].items():
        require(type(calls) is dict, "plan sites")
        for nr, entries in calls.items():
            require(re.fullmatch("[1-9][0-9]{0,2}", nr) and type(entries) is list
                    and 1 <= len(entries) <= 16, "plan site list")
            require(int(nr) not in XATTR or role in ("ordinary", "worker"), "ACL write outside runtime")
            require(nr != "56" or entries == CLONE_SITE, "thread birth outside __clone")
            for entry in entries:
                require(type(entry) is dict and len(entry) == 2 and entry.get("select") in SELECT
                        and (type(entry.get("symbol")) is str) != (type(entry.get("rust")) is str),
                        "plan site entry")
                name = entry.get("symbol") or entry.get("rust")
                require(0 < len(name) <= 256 and name.isascii() and name.isprintable(), "plan symbol")
    required = {role: set(nrs) for role, nrs in REQUIRED.items()}
    if births["max"]:
        required["ordinary"].add(56)
        required["worker"] = {60}
    for role, nrs in required.items():
        require(nrs <= {int(nr) for nr in plan["sites"][role]}, "required reviewed site missing")
    for nr in XATTR:
        require(any(str(nr) in plan["sites"][role] for role in ("ordinary", "worker")),
                "listener ACL site missing")


def check_base(base):
    require(type(base) is dict and not set(RESOLVED) & base.keys(), "base manifest resolves user sites")
    symbols.exact(base["operands"], KERNEL_OPERANDS)


def resolve(base, plan, arxd, b1, objdump, runner):
    images = {"arxd": arxd, "arxcovo_b1": b1}
    markers = {}
    for label, name in MARKER_SYMBOLS.items():
        markers[label] = function(arxd, {"rust": name})[0].value - arxd.base
    sites = {}
    for role, calls in plan["sites"].items():
        image = images["arxcovo_b1" if role == "b1" else "arxd"]
        sites[role] = {}
        for nr, entries in calls.items():
            found = set()
            for entry in entries:
                fn, end = function(image, entry)
                found.update(syscall_sites(image, fn, end, int(nr), entry["select"], objdump, runner))
            require(len(found) <= 64, "too many reviewed sites")
            sites[role][nr] = sorted(found)
    m = dict(base, markers=markers, sites=sites, worker_births=dict(plan["worker_births"]),
             operands={**base["operands"], **USER_OPERANDS})
    symbols.validate(m)
    for name, image in images.items():
        with os.fdopen(os.dup(image.fd), "rb") as stream:
            stream.seek(0)
            symbols.inspect_elf(stream, m, name)
    return m


def sealed(data):
    """A Linux memfd holding exactly `data`, sealed against write, grow, shrink and any
    further seal change. Refuses where the kernel offers no sealing."""
    require(hasattr(os, "memfd_create") and hasattr(os, "MFD_ALLOW_SEALING"),
            "sealed memory file unavailable")
    import fcntl
    fd = os.memfd_create("arxcovo-trace-elf", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", F_ADD_SEALS), SEALS)
        require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", F_GET_SEALS)) & SEALS == SEALS,
                "sealed memory file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def contents(fd, size):
    """Every byte of `fd` from offset 0, reading at most `size + 1`."""
    os.lseek(fd, 0, os.SEEK_SET)
    chunks, total = [], 0
    while total <= size:
        block = os.read(fd, min(1 << 20, size + 1 - total))
        if not block:
            break
        chunks.append(block)
        total += len(block)
    return b"".join(chunks)


def generate(base, plan, images, objdump, runner, seal=sealed):
    """Resolve from `images` (the bytes already read). objdump and the ELF checks read only
    one sealed descriptor per image, holding exactly those pinned bytes."""
    check_base(base)
    check_plan(plan)
    require(type(images) is dict and set(images) == set(IMAGES), "release images")
    for name in IMAGES:
        data = images[name]
        require(type(data) is bytes and len(data) == base["files"][name]["size"]
                and hashlib.sha256(data).hexdigest() == base["pins"][name],
                "release image does not match its pin")
    fds = {}
    try:
        for name in IMAGES:
            fds[name] = seal(images[name])
            require(contents(fds[name], len(images[name])) == images[name], "sealed image")
        parsed = {name: parse_elf(fds[name], images[name]) for name in IMAGES}
        m = resolve(base, plan, parsed["arxd"], parsed["arxcovo_b1"], objdump, runner)
        for name in IMAGES:
            require(contents(fds[name], len(images[name])) == images[name], "sealed image changed")
        return m
    finally:
        for fd in fds.values():
            os.close(fd)


def run_objdump(argv, fds=(), limit=LISTING_LIMIT):
    """Bounded while reading: more than `limit` bytes kills the tool and refuses. Only `fds`
    (the sealed images) are inherited."""
    env = {"LC_ALL": "C"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "C:\\Windows")
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, close_fds=True,
                            pass_fds=tuple(fds))
    timer = threading.Timer(TOOL_TIMEOUT, proc.kill)
    timer.start()
    try:
        chunks, total = [], 0
        while block := proc.stdout.read(65536):
            total += len(block)
            require(total <= limit, "objdump listing bound")
            chunks.append(block)
        require(proc.wait(TOOL_TIMEOUT) == 0, "objdump failed")
        data = b"".join(chunks)
        require(data.isascii(), "objdump listing")
        return data.decode("ascii")
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def read_json(path):
    raw = symbols.checked_file(path, JSON_LIMIT, None, lambda f: f.read(JSON_LIMIT + 1))
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=symbols.unique)
    except ValueError:
        raise Refused("JSON input") from None


def read_image(path, base, name):
    size = symbols.number(base["files"][name]["size"], 64, ELF_LIMIT)
    pin = base["pins"][name]
    record.hex_pin(pin)
    # No-follow walk, regular file, size checked before reading, digest over those bytes.
    data = symbols.checked_file(path, size, pin, lambda f: f.read(size + 1))
    require(len(data) == size, "input size")
    return data


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid arguments")


def main(argv=None, runner=run_objdump):
    parser = Parser(allow_abbrev=False)
    for name in ("base", "plan", "arxd", "arxcovo-b1", "objdump", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    try:
        args = parser.parse_args(argv)
        require(sys.platform.startswith("linux"), "Linux host required")
        require(all(p.is_absolute() and ".." not in p.parts
                    for p in (args.base, args.plan, args.arxd, args.arxcovo_b1, args.objdump,
                              args.output)), "absolute paths required")
        base, plan = read_json(args.base), read_json(args.plan)
        require(type(base) is dict and type(base.get("pins")) is dict
                and type(base.get("files")) is dict, "base manifest")
        images = {name: read_image(path, base, name)
                  for name, path in (("arxd", args.arxd), ("arxcovo_b1", args.arxcovo_b1))}
        m = generate(base, plan, images, args.objdump, runner)
        data = json.dumps(m, sort_keys=True, separators=(",", ":")).encode("ascii")
        require(len(data) <= JSON_LIMIT, "manifest size")
        # Owner-private parent without links; exclusive 0600 file, never a replacement.
        record.write_once(args.output.parent, args.output.name, data, 0o600)
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc) if isinstance(exc, Refused) else "input, tool or output error"
        print(json.dumps({"status": "refused", "reason": label}), file=sys.stderr)
        return 1
    print(json.dumps({"status": "generated", "manifest_sha256": record.digest(data)},
                     separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
