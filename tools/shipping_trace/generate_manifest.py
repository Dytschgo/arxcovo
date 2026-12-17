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
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import record
from rsp import Refused, require
import symbols

ELF_LIMIT = 512 << 20
JSON_LIMIT = 65536
LISTING_LIMIT = 4 << 20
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
ROLES = ("main", "ordinary", "worker", "child", "b1", "actor")
# Sites every qualifying release needs. Worker births add ordinary 56 and worker 60.
REQUIRED = {"main": {56, 125, 126, 317, 435}, "ordinary": {125, 126}, "child": {322},
            "b1": {116, 117, 119, 126, 157, 322}}
XATTR = (188, 190)
SELECT = ("all", "nr")
LINE = re.compile(r"\s*([0-9a-f]{1,16}):\s+(\S.*?)\s*")
IMMEDIATE = re.compile(r"mov[lq]?\s+\$0x([0-9a-f]{1,8}),%[er]ax")


@dataclass(frozen=True)
class Function:
    name: str
    value: int
    size: int


@dataclass(frozen=True)
class Image:
    path: Path
    data: bytes
    loads: tuple
    base: int
    functions: tuple

    def bytes_at(self, vaddr, size):
        for va, filesz, offset, _ in self.loads:
            if va <= vaddr and vaddr + size <= va + filesz:
                return self.data[offset + vaddr - va:offset + vaddr - va + size]
        require(False, "address outside the file image")

    def executable(self, start, end):
        return any(flags & 1 and va <= start and end <= va + filesz
                   for va, filesz, _, flags in self.loads)


def parse_elf(path, data):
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
    functions = []
    for at in range(offset + 24, offset + size, 24):
        name, info, _, _, value, length = struct.unpack_from("<IBBHQQ", data, at)
        if info & 0xf != 2 or not length:  # STT_FUNC with a body
            continue
        require(name < len(names), "symbol name")
        end = names.find(b"\0", name)
        require(end >= 0, "symbol name")
        functions.append(Function(names[name:end].decode("ascii", "replace"), value, length))
    return Image(path, data, tuple(loads), min(executable), tuple(functions))


def load_elf(path, pin, size):
    data = Path(path).read_bytes()
    require(len(data) == size and hashlib.sha256(data).hexdigest() == pin,
            "release image does not match its pin")
    return parse_elf(path, data)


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
    fn = found[0]
    require(image.executable(fn.value, fn.value + fn.size), "symbol outside executable code")
    return fn


def listing(image, fn, objdump, runner):
    text = runner([str(objdump), "-d", "-w", "--no-show-raw-insn", "-M", "att",
                   f"--start-address=0x{fn.value:x}", f"--stop-address=0x{fn.value + fn.size:x}",
                   str(image.path)])
    require(type(text) is str and len(text) <= LISTING_LIMIT, "objdump listing")
    instructions = []
    for line in text.splitlines():
        match = LINE.fullmatch(line)
        if match:
            address = int(match.group(1), 16)
            require(fn.value <= address < fn.value + fn.size
                    and (not instructions or instructions[-1][0] < address), "objdump listing order")
            instructions.append((address, match.group(2)))
    require(instructions and instructions[0][0] == fn.value, "objdump listing")
    return instructions


def accumulator(instructions, index):
    """The immediate the nearest earlier write leaves in eax, or None if unknown."""
    for _, text in reversed(instructions[:index]):
        if text.startswith(("call", "syscall", "jmp", "ret")):
            return None
        match = IMMEDIATE.fullmatch(text)
        if match:
            return int(match.group(1), 16)
        if re.fullmatch(r"xor\s+%eax,%eax", text):
            return 0
        if re.search(r",%[er]ax$|,%ax$|,%al$", text):
            return None
    return None


def syscall_sites(image, fn, nr, select, objdump, runner):
    instructions = listing(image, fn, objdump, runner)
    sites = []
    for index, (address, text) in enumerate(instructions):
        if text != "syscall":
            continue
        require(image.bytes_at(address, 2) == b"\x0f\x05", "syscall bytes")
        if select == "all" or accumulator(instructions, index) == nr:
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
    check_base(base)
    check_plan(plan)
    images = {"arxd": arxd, "arxcovo_b1": b1}
    markers = {}
    for label, name in MARKER_SYMBOLS.items():
        markers[label] = function(arxd, {"rust": name}).value - arxd.base
    sites = {}
    for role, calls in plan["sites"].items():
        image = images["arxcovo_b1" if role == "b1" else "arxd"]
        sites[role] = {}
        for nr, entries in calls.items():
            found = set()
            for entry in entries:
                found.update(syscall_sites(image, function(image, entry), int(nr), entry["select"],
                                           objdump, runner))
            require(len(found) <= 64, "too many reviewed sites")
            sites[role][nr] = sorted(found)
    m = dict(base, markers=markers, sites=sites, worker_births=dict(plan["worker_births"]),
             operands={**base["operands"], **USER_OPERANDS})
    symbols.validate(m)
    for name, image in images.items():
        require(len(image.data) == m["files"][name]["size"]
                and hashlib.sha256(image.data).hexdigest() == m["pins"][name], "release image pin")
        with open(image.path, "rb") as stream:
            symbols.inspect_elf(stream, m, name)
    return m


def read_json(path):
    raw = Path(path).read_bytes()
    require(len(raw) <= JSON_LIMIT, "JSON input size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=symbols.unique)


def run_objdump(argv):
    done = subprocess.run(argv, capture_output=True, check=True, timeout=120, env={"LC_ALL": "C"})
    require(len(done.stdout) <= LISTING_LIMIT, "objdump listing")
    return done.stdout.decode("ascii")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid arguments")


def main(argv=None, runner=run_objdump):
    parser = Parser(allow_abbrev=False)
    for name in ("base", "plan", "arxd", "arxcovo-b1", "objdump", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    try:
        args = parser.parse_args(argv)
        require(all(p.is_absolute() for p in (args.base, args.plan, args.arxd, args.arxcovo_b1,
                                              args.objdump, args.output)), "absolute paths required")
        base, plan = read_json(args.base), read_json(args.plan)
        require(type(base) is dict and type(base.get("pins")) is dict
                and type(base.get("files")) is dict, "base manifest")
        arxd = load_elf(args.arxd, base["pins"]["arxd"], base["files"]["arxd"]["size"])
        b1 = load_elf(args.arxcovo_b1, base["pins"]["arxcovo_b1"], base["files"]["arxcovo_b1"]["size"])
        m = resolve(base, plan, arxd, b1, args.objdump, runner)
        data = json.dumps(m, sort_keys=True, separators=(",", ":")).encode("ascii")
        require(len(data) <= JSON_LIMIT, "manifest size")
        with open(args.output, "xb") as out:
            out.write(data)
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc) if isinstance(exc, Refused) else "input, tool or output error"
        print(json.dumps({"status": "refused", "reason": label}), file=sys.stderr)
        return 1
    print(json.dumps({"status": "generated", "manifest_sha256": record.digest(data)},
                     separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
