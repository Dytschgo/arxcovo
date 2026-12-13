#!/usr/bin/env python3
"""Audit the pre-validation entry of an x86_64 Linux static PIE (ADR 0101, Proof 3).

``verify_entry`` is the independent ELF and machine-code verifier named by the
ADR 0101 Proof 3 decision (owner decision 2026-12-13, D2-2 proof 3 entry
grounding). It is stdlib-only Python 3 and has two layers:

1. A pure-Python ELF64 parser and static checks. They run on every OS.
2. A control-flow walk over a GNU ``objdump`` listing of the entry section.
   The walk starts at ``e_entry`` and covers all code reachable before the
   success handoff to ``_start``. The listing is cross-checked byte for byte
   against the ELF file, so a stale or partial listing is refused.
3. With role gates, a whole-binary audit that each reserved function runs only
   from its role-gate caller after that caller compared the entry gate object
   with the role's own token, and that only the entry writes that object.

The verifier fails closed. Any construct it does not positively understand is
a violation. Exit status 0 means every check passed, 1 means at least one
violation, and 2 means the input could not be audited (malformed ELF, missing
or inconsistent disassembly, bad arguments).

What a pass does and does not establish is documented in ``README.md`` next to
this file.
"""
from __future__ import annotations

import argparse
import array
import bisect
import dataclasses
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from typing import Dict, FrozenSet, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

EXIT_PASS = 0
EXIT_VIOLATION = 1
EXIT_ERROR = 2

# --------------------------------------------------------------------------
# ELF constants (System V gABI, x86_64 psABI)
# --------------------------------------------------------------------------
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_DYN = 3
EM_X86_64 = 62
ALLOWED_OSABI = (0, 3)  # ELFOSABI_NONE (System V), ELFOSABI_GNU

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_TLS = 7
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9
SHT_RELR = 19

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_GNU_IFUNC = 10
SHN_UNDEF = 0
SHN_LORESERVE = 0xFF00

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_STRTAB = 5
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_INIT = 12
DT_FINI = 13
DT_RPATH = 15
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_TEXTREL = 22
DT_JMPREL = 23
DT_PLTREL = 20
DT_BIND_NOW = 24
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_RUNPATH = 29
DT_FLAGS = 30
DT_PREINIT_ARRAY = 32
DT_PREINIT_ARRAYSZ = 33
DT_RELRSZ = 35
DT_RELR = 36
DT_RELRENT = 37
DT_DEPAUDIT = 0x6FFFFEFB
DT_AUDIT = 0x6FFFFEFC
DT_FLAGS_1 = 0x6FFFFFFB
DT_VERNEED = 0x6FFFFFFE
DT_AUXILIARY = 0x7FFFFFFD
DT_FILTER = 0x7FFFFFFF

DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

R_X86_64_RELATIVE = 8
R_X86_64_IRELATIVE = 37

# Dynamic tags that pull in external code or search paths. Each one refuses.
FORBIDDEN_DT = {
    DT_NEEDED: "dt-needed",
    DT_RPATH: "dt-rpath",
    DT_RUNPATH: "dt-runpath",
    DT_AUDIT: "dt-audit",
    DT_DEPAUDIT: "dt-depaudit",
    DT_AUXILIARY: "dt-auxiliary",
    DT_FILTER: "dt-filter",
    DT_VERNEED: "dt-verneed",
    DT_TEXTREL: "dt-textrel",
}

# Sections whose bytes are relocated, run as constructors, or hold TLS images.
# The pre-validation code may not reference them at all.
PROTECTED_SECTIONS = (
    ".got", ".got.plt", ".plt", ".plt.got", ".plt.sec", ".init", ".fini",
    ".init_array", ".preinit_array", ".fini_array", ".ctors", ".dtors",
    ".dynamic", ".data.rel.ro", ".tdata", ".tbss",
)

# Symbols that are startup or constructor machinery. ``e_entry`` and every
# reachable pre-validation branch must avoid them.
STARTUP_SYMBOLS = (
    "_dlstart", "_dlstart_c", "_dl_start", "_dl_relocate_static_pie",
    "__libc_start_main", "__libc_csu_init", "_init", "_fini",
    "__libc_init_first", "__init_libc", "__libc_start_init",
)

# Tight x86_64 Linux syscall allowlist for ADR 0101 entry validation (B1 D-Bus
# client, environment grounding and refusal). Everything else refuses,
# including execve, fork, clone, write, mmap, mprotect, prctl, capset, ptrace,
# setuid and setgid.
SYSCALL_ALLOWLIST: Dict[int, str] = {
    0: "read",
    3: "close",
    5: "fstat",
    6: "lstat",
    7: "poll",
    39: "getpid",
    41: "socket",
    42: "connect",
    46: "sendmsg",
    47: "recvmsg",
    52: "getpeername",
    55: "getsockopt",
    72: "fcntl",
    102: "getuid",
    107: "geteuid",
    217: "getdents64",
    228: "clock_gettime",
    231: "exit_group",
    257: "openat",
    262: "newfstatat",
    271: "ppoll",
    332: "statx",
    434: "pidfd_open",
}
SYS_EXIT_GROUP = 231
REFUSAL_STATUS = 3  # ADR 0101: every entry refusal calls exit_group(3).


# --------------------------------------------------------------------------
# Diagnostics
# --------------------------------------------------------------------------
class AuditError(Exception):
    """The input cannot be audited. Reported with exit status 2."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclasses.dataclass(frozen=True, order=True)
class Violation:
    addr: int
    code: str
    detail: str

    def as_json(self) -> dict:
        return {"code": self.code, "addr": None if self.addr < 0 else hex(self.addr),
                "detail": self.detail}

    def human(self) -> str:
        where = "" if self.addr < 0 else f" @{self.addr:#x}"
        return f"FAIL {self.code}{where}: {self.detail}"


@dataclasses.dataclass
class Report:
    violations: List[Violation] = dataclasses.field(default_factory=list)
    facts: Dict[str, object] = dataclasses.field(default_factory=dict)

    def add(self, code: str, detail: str, addr: Optional[int] = None) -> None:
        v = Violation(-1 if addr is None else addr, code, detail)
        if v not in self.violations:
            self.violations.append(v)

    @property
    def ok(self) -> bool:
        return not self.violations

    def codes(self) -> Set[str]:
        return {v.code for v in self.violations}

    def as_json(self) -> dict:
        return {"ok": self.ok,
                "violations": [v.as_json() for v in sorted(self.violations)],
                "facts": self.facts}


# --------------------------------------------------------------------------
# ELF64 parser
# --------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int

    def contains(self, addr: int) -> bool:
        return self.vaddr <= addr < self.vaddr + self.memsz


@dataclasses.dataclass(frozen=True)
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int

    @property
    def end(self) -> int:
        return self.addr + self.size

    def contains(self, addr: int) -> bool:
        return self.addr <= addr < self.end


@dataclasses.dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    type: int
    bind: int
    shndx: int


@dataclasses.dataclass(frozen=True)
class Reloc:
    offset: int
    type: int
    sym: int
    addend: Optional[int]      # None for REL/RELR: the addend is the slot's in-place value
    source: str
    view: str = "dynamic"      # "dynamic" (what the loader applies) or "section" (section headers)


@dataclasses.dataclass
class Elf:
    data: bytes
    e_type: int
    e_entry: int
    segments: List[Segment]
    sections: List[Section]
    symbols: Optional[List[Symbol]]
    dynamic: Optional[List[Tuple[int, int]]]

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise AuditError("malformed-elf", f"read {size} bytes at {offset:#x} beyond file end")
        return self.data[offset:offset + size]

    def loads(self) -> List[Segment]:
        return [s for s in self.segments if s.type == PT_LOAD]

    def vaddr_to_offset(self, addr: int, size: int) -> int:
        for seg in self.loads():
            if seg.vaddr <= addr and addr + size <= seg.vaddr + seg.filesz:
                return seg.offset + (addr - seg.vaddr)
        raise AuditError("malformed-elf", f"address {addr:#x}+{size} is not file-backed by PT_LOAD")

    def sections_named(self, name: str) -> List[Section]:
        return [s for s in self.sections if s.name == name]

    def section_at(self, addr: int) -> Optional[Section]:
        for sec in self.sections:
            if sec.flags & SHF_ALLOC and sec.size and sec.contains(addr):
                return sec
        return None

    def dyn_values(self, tag: int) -> List[int]:
        return [v for t, v in (self.dynamic or []) if t == tag]

    def dyn_value(self, tag: int) -> Optional[int]:
        values = self.dyn_values(tag)
        if len(values) > 1:
            raise AuditError("malformed-elf", f"duplicate dynamic tag {tag:#x}")
        return values[0] if values else None


def _cstr(blob: bytes, offset: int, what: str) -> str:
    if offset >= len(blob):
        raise AuditError("malformed-elf", f"{what} name offset {offset:#x} outside string table")
    end = blob.find(b"\0", offset)
    if end < 0:
        raise AuditError("malformed-elf", f"{what} name at {offset:#x} is not NUL terminated")
    return blob[offset:end].decode("utf-8", "replace")


def parse_elf(data: bytes) -> Elf:
    """Parse the parts of an ELF64 LE x86_64 image the audit needs."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise AuditError("not-elf", "missing ELF magic")
    if data[4] != ELFCLASS64:
        raise AuditError("elf-class", "not ELFCLASS64")
    if data[5] != ELFDATA2LSB:
        raise AuditError("elf-data", "not ELFDATA2LSB (little-endian)")
    if data[6] != EV_CURRENT:
        raise AuditError("elf-version", "EI_VERSION is not EV_CURRENT")
    if data[7] not in ALLOWED_OSABI:
        raise AuditError("elf-osabi", f"unexpected EI_OSABI {data[7]}")
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, _flags, e_ehsize,
     e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16)
    if e_machine != EM_X86_64:
        raise AuditError("elf-machine", f"e_machine {e_machine} is not EM_X86_64 (62)")
    if e_version != EV_CURRENT or e_ehsize != 64:
        raise AuditError("malformed-elf", "unexpected e_version or e_ehsize")
    if e_phnum and e_phentsize != 56:
        raise AuditError("malformed-elf", f"e_phentsize {e_phentsize} != 56")
    if e_phnum == 0xFFFF:
        raise AuditError("malformed-elf", "extended program header numbering is not supported")
    if e_shoff == 0 or e_shnum == 0:
        raise AuditError("missing-sections", "no section headers (extended numbering or stripped headers)")
    if e_shentsize != 64:
        raise AuditError("malformed-elf", f"e_shentsize {e_shentsize} != 64")
    if e_shstrndx >= e_shnum:
        raise AuditError("malformed-elf", "e_shstrndx out of range")
    if e_phoff + e_phnum * 56 > len(data) or e_shoff + e_shnum * 64 > len(data):
        raise AuditError("malformed-elf", "program or section headers beyond file end")

    segments = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * 56)
        if p_filesz > p_memsz and p_type == PT_LOAD:
            raise AuditError("malformed-elf", f"PT_LOAD {i} filesz exceeds memsz")
        if p_offset + p_filesz > len(data):
            raise AuditError("malformed-elf", f"program header {i} extends beyond file end")
        segments.append(Segment(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

    raw_sections = []
    for i in range(e_shnum):
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _info, _align,
         sh_entsize) = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * 64)
        if sh_type != SHT_NOBITS and sh_offset + sh_size > len(data):
            raise AuditError("malformed-elf", f"section {i} extends beyond file end")
        raw_sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
                             sh_entsize))
    shstr = raw_sections[e_shstrndx]
    if shstr[1] != SHT_STRTAB:
        raise AuditError("malformed-elf", "e_shstrndx is not a string table")
    shstr_blob = data[shstr[4]:shstr[4] + shstr[5]]
    sections = [Section(i, _cstr(shstr_blob, r[0], "section") if i else "", r[1], r[2], r[3], r[4],
                        r[5], r[6], r[7]) for i, r in enumerate(raw_sections)]

    symbols: Optional[List[Symbol]] = None
    symtabs = [s for s in sections if s.type == SHT_SYMTAB]
    if len(symtabs) > 1:
        raise AuditError("malformed-elf", "more than one SHT_SYMTAB")
    if symtabs:
        symtab = symtabs[0]
        if symtab.entsize != 24 or symtab.size % 24:
            raise AuditError("malformed-elf", "SHT_SYMTAB entry size is not 24")
        if symtab.link >= len(sections) or sections[symtab.link].type != SHT_STRTAB:
            raise AuditError("malformed-elf", "SHT_SYMTAB sh_link is not a string table")
        strtab = sections[symtab.link]
        str_blob = data[strtab.offset:strtab.offset + strtab.size]
        symbols = []
        for off in range(symtab.offset + 24, symtab.offset + symtab.size, 24):
            st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, off)
            symbols.append(Symbol(_cstr(str_blob, st_name, "symbol"), st_value, st_size,
                                  st_info & 0xF, st_info >> 4, st_shndx))

    dynamic: Optional[List[Tuple[int, int]]] = None
    dyn_segments = [s for s in segments if s.type == PT_DYNAMIC]
    if len(dyn_segments) > 1:
        raise AuditError("malformed-elf", "more than one PT_DYNAMIC")
    if dyn_segments:
        seg = dyn_segments[0]
        dynamic = []
        for off in range(seg.offset, seg.offset + seg.filesz - 15, 16):
            tag, val = struct.unpack_from("<qQ", data, off)
            if tag == DT_NULL:
                break
            dynamic.append((tag & 0xFFFFFFFFFFFFFFFF, val))
        else:
            raise AuditError("malformed-elf", "PT_DYNAMIC has no DT_NULL terminator")

    return Elf(data, e_type, e_entry, segments, sections, symbols, dynamic)


# --------------------------------------------------------------------------
# Static ELF checks
# --------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class RoleGate:
    """``TARGET`` runs only when ``CALLER`` saw the gate symbol equal ``TOKEN``."""
    target: str
    caller: str
    token: int


@dataclasses.dataclass
class Options:
    entry_symbol: str = "_arx_entry"
    handoff_symbol: str = "_start"
    entry_section: str = ".text.arx_entry"
    allow_gate_write_symbol: Optional[str] = None
    gated_symbols: Sequence[str] = ()
    role_gates: Dict[str, RoleGate] = dataclasses.field(default_factory=dict)


MAX_TOKEN = 0x7FFFFFFF


def validate_options(opts: Options) -> None:
    """Reject inconsistent role-gate arguments before anything is audited."""
    tokens: Dict[int, str] = {}
    for target, gate in opts.role_gates.items():
        if gate.target != target:
            raise AuditError("bad-arguments", f"role gate key {target!r} names {gate.target!r}")
        if target not in opts.gated_symbols:
            raise AuditError("bad-arguments", f"--role-gate target {target!r} is not a --gated-symbol")
        if not 0 < gate.token <= MAX_TOKEN:
            raise AuditError("bad-arguments", f"--role-gate token for {target!r} must be in 1..{MAX_TOKEN:#x}")
        if gate.token in tokens:
            raise AuditError("bad-arguments",
                             f"--role-gate token {gate.token} is shared by {tokens[gate.token]!r} and {target!r}")
        tokens[gate.token] = target
    if opts.role_gates and not opts.allow_gate_write_symbol:
        raise AuditError("bad-arguments", "--role-gate needs --allow-gate-write-symbol naming the gate object")


def whole_binary(opts: Options) -> bool:
    """Gated paths and the gate object need every executable section disassembled."""
    return bool(opts.gated_symbols or opts.allow_gate_write_symbol)


def _is_code_section(sec: "Section") -> bool:
    return bool(sec.flags & SHF_ALLOC and sec.flags & SHF_EXECINSTR and sec.size and sec.type != SHT_NOBITS)


@dataclasses.dataclass
class Context:
    """Facts the ELF layer hands to the machine-code walk."""
    elf: Elf
    relocated: List[int]                       # sorted relocated slot addresses
    relocs: List[Reloc]
    reloc_values: Dict[int, List[Optional[int]]]  # slot -> resolved link-time value(s)
    protected: List[Tuple[int, int, str]]      # [start, end) ranges the entry must not touch
    constructors: Set[int]                     # constructor / startup code addresses
    entry_addr: Optional[int] = None
    handoff_addr: Optional[int] = None
    entry_section: Optional[Section] = None
    gate_range: Optional[Tuple[int, int]] = None


def _read_relocs(elf: Elf, offset: int, size: int, entsize: int, rela: bool, source: str,
                 view: str = "dynamic") -> List[Reloc]:
    want = 24 if rela else 16
    if entsize != want or size % want:
        raise AuditError("malformed-elf", f"{source}: entry size {entsize} != {want}")
    out = []
    blob = elf.read(offset, size)
    for i in range(0, size, want):
        if rela:
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", blob, i)
        else:
            (r_offset, r_info), r_addend = struct.unpack_from("<QQ", blob, i), None
        out.append(Reloc(r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend, source, view))
    return out


def _read_relr(elf: Elf, offset: int, size: int, source: str, view: str = "dynamic") -> List[Reloc]:
    """Decode SHT_RELR / DT_RELR. Every entry is an R_X86_64_RELATIVE with an in-place addend."""
    if size % 8:
        raise AuditError("malformed-elf", f"{source}: size is not a multiple of 8")
    out: List[Reloc] = []
    blob = elf.read(offset, size)
    base: Optional[int] = None
    for i in range(0, size, 8):
        (entry,) = struct.unpack_from("<Q", blob, i)
        if entry & 1 == 0:
            out.append(Reloc(entry, R_X86_64_RELATIVE, 0, None, source, view))
            base = entry + 8
        else:
            if base is None:
                raise AuditError("malformed-elf", f"{source}: bitmap before first address entry")
            for bit in range(1, 64):
                if entry >> bit & 1:
                    out.append(Reloc(base + (bit - 1) * 8, R_X86_64_RELATIVE, 0, None, source, view))
            base += 63 * 8
    return out


# (name, address tag, size tag, entry-size tag, kind, ELF64 entry size)
DYNAMIC_RELOC_TABLES = (
    ("DT_RELA", DT_RELA, DT_RELASZ, DT_RELAENT, "rela", 24),
    ("DT_REL", DT_REL, DT_RELSZ, DT_RELENT, "rel", 16),
    ("DT_RELR", DT_RELR, DT_RELRSZ, DT_RELRENT, "relr", 8),
)
SECTION_RELOC_KINDS = {SHT_RELA: ("rela", 24), SHT_REL: ("rel", 16), SHT_RELR: ("relr", 8)}


def _read_table(elf: Elf, offset: int, size: int, kind: str, source: str, view: str) -> List[Reloc]:
    if kind == "relr":
        return _read_relr(elf, offset, size, source, view)
    return _read_relocs(elf, offset, size, 24 if kind == "rela" else 16, kind == "rela", source, view)


def _reloc_extents(tables: List[Tuple[str, int, int]]) -> Dict[str, List[Tuple[int, int]]]:
    """Non-empty ``[start, end)`` byte extents per table kind.

    RELA and REL records are self-contained, so adjacent or overlapping tables
    merge into one extent. RELR decoding depends on where a table starts, so
    RELR tables are compared one by one.
    """
    out: Dict[str, List[List[int]]] = {}
    for kind, addr, size in sorted(tables):
        if not size:
            continue
        spans = out.setdefault(kind, [])
        if kind != "relr" and spans and addr <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], addr + size)
        else:
            spans.append([addr, addr + size])
    return {kind: [(lo, hi) for lo, hi in spans] for kind, spans in out.items()}


def compare_reloc_extents(dynamic: List[Tuple[str, int, int]], sections: List[Tuple[str, int, int]],
                          report: Report) -> None:
    """The loader's tables and the allocated relocation sections must describe the same bytes."""
    def shown(spans: List[Tuple[int, int]]) -> str:
        return ", ".join(f"{lo:#x}+{hi - lo}" for lo, hi in spans) or "none"

    dyn, sec = _reloc_extents(dynamic), _reloc_extents(sections)
    for kind in sorted(set(dyn) | set(sec)):
        d, s = dyn.get(kind, []), sec.get(kind, [])
        if d != s:
            report.add("reloc-view-mismatch",
                       f"{kind.upper()} tables differ: dynamic view {shown(d)}, SHF_ALLOC section view "
                       f"{shown(s)}", (d or s)[0][0])


def collect_relocations(elf: Elf, report: Report) -> List[Reloc]:
    """Read every relocation through both the dynamic table and the section headers.

    Each present table needs a complete, consistent (address, size, entry size)
    description. A partial or inconsistent one is a violation and its table is
    not read; the audit has already failed at that point. With ``PT_DYNAMIC``
    present, the dynamic tables and the allocated relocation sections must
    cover exactly the same bytes per table kind (``reloc-view-mismatch``).
    """
    relocs: List[Reloc] = []
    dyn_tables: List[Tuple[str, int, int]] = []
    sec_tables: List[Tuple[str, int, int]] = []
    if elf.dynamic is not None:
        for name, addr_tag, size_tag, ent_tag, kind, want in DYNAMIC_RELOC_TABLES:
            addr, size, ent = (elf.dyn_value(addr_tag), elf.dyn_value(size_tag), elf.dyn_value(ent_tag))
            if addr is None and size is None and ent is None:
                continue
            if addr is None or size is None or ent is None:
                report.add("reloc-metadata", f"{name}: address, size and entry size tags must all be "
                                             f"present (address={addr}, size={size}, entsize={ent})")
                continue
            if ent != want or size % want:
                report.add("reloc-metadata", f"{name}: entry size {ent} (want {want}) or size {size} "
                                             f"is inconsistent", addr)
                continue
            try:
                offset = elf.vaddr_to_offset(addr, size)
            except AuditError:
                report.add("reloc-metadata", f"{name}: table at {addr:#x}+{size} is not file-backed", addr)
                continue
            relocs += _read_table(elf, offset, size, kind, name, "dynamic")
            dyn_tables.append((kind, addr, size))
        jmprel, pltrelsz, pltrel = (elf.dyn_value(DT_JMPREL), elf.dyn_value(DT_PLTRELSZ),
                                    elf.dyn_value(DT_PLTREL))
        if jmprel is not None or pltrelsz is not None:
            report.add("dt-jmprel", "DT_JMPREL/PLT relocations are present; lazy or PLT binding is forbidden")
            if jmprel is None or pltrelsz is None or pltrel not in (DT_RELA, DT_REL):
                report.add("reloc-metadata", "DT_JMPREL needs DT_PLTRELSZ and DT_PLTREL (DT_RELA or DT_REL)")
            else:
                kind = "rela" if pltrel == DT_RELA else "rel"
                if pltrelsz % (24 if kind == "rela" else 16):
                    report.add("reloc-metadata", f"DT_PLTRELSZ {pltrelsz} is not a whole number of entries")
                else:
                    try:
                        relocs += _read_table(elf, elf.vaddr_to_offset(jmprel, pltrelsz), pltrelsz, kind,
                                              "DT_JMPREL", "dynamic")
                        dyn_tables.append((kind, jmprel, pltrelsz))
                    except AuditError:
                        report.add("reloc-metadata", "DT_JMPREL table is not file-backed", jmprel)
    for sec in elf.sections:
        if sec.type not in SECTION_RELOC_KINDS:
            continue
        if not sec.flags & SHF_ALLOC:
            report.add("static-reloc-section",
                       f"non-allocated relocation section {sec.name!r} in a final executable")
            continue
        kind, want = SECTION_RELOC_KINDS[sec.type]
        if sec.entsize != want or sec.size % want:
            report.add("reloc-metadata", f"{sec.name}: sh_entsize {sec.entsize} (want {want}) or size "
                                         f"{sec.size} is inconsistent", sec.addr)
            continue
        relocs += _read_table(elf, sec.offset, sec.size, kind, sec.name, "section")
        sec_tables.append((kind, sec.addr, sec.size))
    if elf.dynamic is not None:
        compare_reloc_extents(dyn_tables, sec_tables, report)
    return relocs


def _file_qword(elf: Elf, addr: int) -> Optional[int]:
    try:
        (value,) = struct.unpack("<Q", elf.read(elf.vaddr_to_offset(addr, 8), 8))
    except AuditError:
        return None
    return value


def resolve_relocations(elf: Elf, relocs: List[Reloc], report: Report) -> Dict[int, List[Optional[int]]]:
    """Resolve each slot's link-time value and cross-check the two views of every slot.

    RELA carries its addend. REL and RELR use the slot's in-place file bytes;
    an unreadable slot is a violation. One view (dynamic or section) may name a
    slot only once, and both views must agree on type, symbol and value. With
    ``PT_DYNAMIC`` present, both views must hold exactly the same set of
    ``(slot, type, symbol, value)`` records (``reloc-view-mismatch``).
    """
    by_slot: Dict[int, List[Tuple[Reloc, Optional[int]]]] = {}
    members: Dict[str, Dict[Tuple[int, int, int, int], int]] = {"dynamic": {}, "section": {}}
    for r in relocs:
        value = r.addend if r.addend is not None else _file_qword(elf, r.offset)
        if value is None:
            report.add("reloc-slot-unreadable",
                       f"{r.source} slot is not file-backed, so its in-place addend cannot be read", r.offset)
        by_slot.setdefault(r.offset, []).append((r, value))
        key = (r.offset, r.type, r.sym, -1 if value is None else value & 0xFFFFFFFFFFFFFFFF)
        view = members.setdefault(r.view, {})
        view[key] = view.get(key, 0) + 1
    if elf.dynamic is not None:
        dyn, sec = members["dynamic"], members["section"]
        for key in sorted(set(dyn) | set(sec)):
            if dyn.get(key, 0) != sec.get(key, 0):
                where = "dynamic" if dyn.get(key, 0) > sec.get(key, 0) else "SHF_ALLOC section"
                report.add("reloc-view-mismatch",
                           f"relocation type {key[1]} value {key[3]:#x} appears more often in the {where} "
                           f"view ({dyn.get(key, 0)} dynamic, {sec.get(key, 0)} section)", key[0])
    values: Dict[int, List[Optional[int]]] = {}
    for off, items in by_slot.items():
        for view in ("dynamic", "section"):
            sources = sorted(r.source for r, _v in items if r.view == view)
            if len(sources) > 1:
                report.add("reloc-duplicate",
                           f"{len(sources)} {view} relocations target one slot ({', '.join(sources)})", off)
        if len({(r.type, r.sym, v) for r, v in items}) > 1:
            shown = ", ".join(f"{r.source}: type {r.type} value "
                              f"{'unreadable' if v is None else hex(v & 0xFFFFFFFFFFFFFFFF)}"
                              for r, v in items)
            report.add("reloc-conflict", f"relocations for one slot disagree ({shown})", off)
        values[off] = [None if v is None else v & 0xFFFFFFFFFFFFFFFF for _r, v in items]
    return values


def _symbols_named(elf: Elf, name: str) -> List[Symbol]:
    return [s for s in elf.symbols or [] if s.name == name and s.shndx != SHN_UNDEF]


def _unique_symbol(elf: Elf, name: str, role: str, report: Report) -> Optional[Symbol]:
    found = _symbols_named(elf, name)
    if not found:
        report.add("missing-symbol", f"{role} symbol {name!r} is not defined in .symtab")
        return None
    if len({(s.value, s.shndx) for s in found}) > 1:
        report.add("ambiguous-symbol", f"{role} symbol {name!r} has several distinct definitions")
        return None
    return found[0]


def _slot_value(elf: Elf, addr: int, values: Dict[int, List[Optional[int]]]) -> Optional[int]:
    if addr in values:
        distinct = set(values[addr])
        return distinct.pop() if len(distinct) == 1 else None
    return _file_qword(elf, addr)


@dataclasses.dataclass
class RangeMap:
    """How the ``PT_LOAD`` segments cover one virtual range ``[start, end)``.

    ``segments`` are every non-empty ``PT_LOAD`` that intersects the range,
    sorted by address. ``invalid`` marks an empty or overflowing range, ``gap``
    a byte no segment maps, ``overlap`` a byte two segments map, and
    ``not_file_backed`` a byte past its segment's ``p_filesz``.
    """
    start: int
    end: int
    segments: List[Segment]
    invalid: bool = False
    gap: bool = False
    overlap: bool = False
    not_file_backed: bool = False


ADDR_LIMIT = 1 << 64
FLAG_NAMES = ((PF_R, "PF_R"), (PF_W, "PF_W"), (PF_X, "PF_X"))


def map_range(elf: Elf, start: int, end: int) -> RangeMap:
    """Exact interval coverage of ``[start, end)`` by the ``PT_LOAD`` segments, at every byte."""
    if not 0 <= start < end <= ADDR_LIMIT:
        return RangeMap(start, end, [], invalid=True)
    segs = sorted((s for s in elf.loads() if s.memsz and s.vaddr < end and start < s.vaddr + s.memsz),
                  key=lambda s: (s.vaddr, s.memsz))
    rm = RangeMap(start, end, segs)
    for i, a in enumerate(segs):
        for b in segs[i + 1:]:
            if max(a.vaddr, b.vaddr, start) < min(a.vaddr + a.memsz, b.vaddr + b.memsz, end):
                rm.overlap = True
    cursor = start
    for s in segs:
        if s.vaddr > cursor:
            rm.gap = True
        cursor = max(cursor, s.vaddr + s.memsz)
    if cursor < end:
        rm.gap = True
    rm.not_file_backed = any(min(end, s.vaddr + s.memsz) > s.vaddr + s.filesz for s in segs)
    return rm


def range_problems(rm: RangeMap, need: int, forbid: int, file_backed: bool, single: bool) -> List[str]:
    """Why ``rm`` is not continuously, uniquely mapped with ``need`` and without ``forbid`` flags."""
    if rm.invalid:
        return ["the range is empty or overflows the address space"]
    problems = []
    if rm.gap:
        problems.append("part of it lies outside every PT_LOAD")
    if rm.overlap:
        problems.append("two PT_LOAD segments map the same byte inside it")
    if single and len(rm.segments) != 1:
        problems.append(f"it lies in {len(rm.segments)} PT_LOAD segments, not exactly one")
    for seg in rm.segments:
        for flag, name in FLAG_NAMES:
            if need & flag and not seg.flags & flag:
                problems.append(f"the PT_LOAD at {seg.vaddr:#x} lacks {name}")
            if forbid & flag and seg.flags & flag:
                problems.append(f"the PT_LOAD at {seg.vaddr:#x} has {name}")
    if file_backed and rm.not_file_backed:
        problems.append("it extends past a PT_LOAD p_filesz")
    return problems


def _exec_mapping(elf: Elf, addr: int, size: int, offset: Optional[int] = None) -> Tuple[List[str], bool]:
    """Problems placing every byte of ``[addr, addr+size)`` in one R+X, non-writable PT_LOAD.

    Returns ``(problems, offset_ok)``. ``offset_ok`` is False when ``offset`` is
    given and is not the file offset the kernel maps at ``addr``.
    """
    rm = map_range(elf, addr, addr + size)
    problems = range_problems(rm, PF_R | PF_X, PF_W, file_backed=True, single=True)
    if len(rm.segments) != 1 or rm.invalid:
        return problems, offset is None
    seg = rm.segments[0]
    return problems, offset is None or seg.offset + (addr - seg.vaddr) == offset


def check_load_overlap(elf: Elf, report: Report) -> None:
    """No two ``PT_LOAD`` segments may map the same virtual byte."""
    loads = [s for s in elf.loads() if s.memsz]
    for i, a in enumerate(loads):
        for b in loads[i + 1:]:
            if a.vaddr < b.vaddr + b.memsz and b.vaddr < a.vaddr + a.memsz:
                report.add("load-overlap", f"PT_LOAD segments at {a.vaddr:#x}+{a.memsz:#x} and "
                                           f"{b.vaddr:#x}+{b.memsz:#x} map the same virtual bytes",
                           max(a.vaddr, b.vaddr))


def check_elf(elf: Elf, opts: Options, report: Report) -> Context:
    """Run every ELF-level check and return the facts the code walk needs."""
    if elf.e_type != ET_DYN:
        report.add("elf-type", f"e_type {elf.e_type} is not ET_DYN (PIE)")
    if elf.e_entry == 0:
        report.add("entry-zero", "e_entry is zero")

    # Program headers.
    if any(s.type == PT_INTERP for s in elf.segments):
        report.add("pt-interp", "PT_INTERP is present; an external program loader would run first")
    if elf.sections_named(".interp"):
        report.add("pt-interp", ".interp section is present")
    for i, seg in enumerate(elf.loads()):
        if seg.flags & PF_W and seg.flags & PF_X:
            report.add("wx-segment", f"PT_LOAD {i} at {seg.vaddr:#x} is both writable and executable",
                       seg.vaddr)
    check_load_overlap(elf, report)
    stacks = [s for s in elf.segments if s.type == PT_GNU_STACK]
    if not stacks:
        report.add("missing-gnu-stack", "PT_GNU_STACK is absent; x86_64 defaults to an executable stack")
    elif any(s.flags & PF_X for s in stacks):
        report.add("exec-stack", "PT_GNU_STACK requests an executable stack")
    if not any(s.type == PT_GNU_RELRO for s in elf.segments):
        report.add("missing-relro", "PT_GNU_RELRO is absent (full RELRO required)")

    # Dynamic section. A static PIE still needs one: DF_1_PIE and BIND_NOW live there.
    if elf.dynamic is None:
        report.add("missing-dynamic", "PT_DYNAMIC is absent; DF_1_PIE and BIND_NOW cannot be shown")
    for tag, _val in elf.dynamic or []:
        code = FORBIDDEN_DT.get(tag)
        if code:
            report.add(code, f"forbidden dynamic tag {tag:#x} ({code})")
    flags = 0
    for value in elf.dyn_values(DT_FLAGS):
        flags |= value
    flags_1 = 0
    for value in elf.dyn_values(DT_FLAGS_1):
        flags_1 |= value
    if flags & DF_TEXTREL:
        report.add("dt-textrel", "DF_TEXTREL is set")
    if not flags_1 & DF_1_PIE:
        report.add("not-pie", "DT_FLAGS_1 lacks DF_1_PIE; ET_DYN without it is a shared object")
    bind_now = (bool(elf.dyn_values(DT_BIND_NOW)) or bool(flags & DF_BIND_NOW)
                or bool(flags_1 & DF_1_NOW))
    if not bind_now:
        report.add("missing-bind-now", "no DT_BIND_NOW, DF_BIND_NOW or DF_1_NOW (full RELRO required)")

    # Relocations: only R_X86_64_RELATIVE into writable PT_LOAD data.
    relocs = collect_relocations(elf, report)
    for r in relocs:
        if r.type == R_X86_64_IRELATIVE:
            report.add("reloc-irelative", f"R_X86_64_IRELATIVE ({r.source}) runs a resolver at startup",
                       r.offset)
        elif r.type != R_X86_64_RELATIVE:
            report.add("reloc-type", f"{r.source} relocation type {r.type} is not R_X86_64_RELATIVE",
                       r.offset)
        if r.sym != 0:
            report.add("reloc-symbol", f"{r.source} relocation references symbol index {r.sym}", r.offset)
        if range_problems(map_range(elf, r.offset, r.offset + 8), PF_W, PF_X, file_backed=False,
                          single=False):
            report.add("reloc-in-readonly", f"{r.source} relocation target is not writable data",
                       r.offset)
    reloc_values = resolve_relocations(elf, relocs, report)
    relocated = sorted(reloc_values)

    protected: List[Tuple[int, int, str]] = []
    for sec in elf.sections:
        if sec.flags & SHF_ALLOC and sec.size and sec.name in PROTECTED_SECTIONS:
            protected.append((sec.addr, sec.end, sec.name))
    for seg in elf.segments:
        if seg.type == PT_TLS and seg.memsz:
            protected.append((seg.vaddr, seg.vaddr + seg.memsz, "PT_TLS"))
        if seg.type == PT_DYNAMIC and seg.memsz:
            protected.append((seg.vaddr, seg.vaddr + seg.memsz, "PT_DYNAMIC"))

    # Constructors: DT_INIT, init arrays and well-known startup symbols.
    constructors: Set[int] = set()
    for tag in (DT_INIT, DT_FINI):
        constructors.update(v for v in elf.dyn_values(tag) if v)
    for arr_tag, size_tag, label in ((DT_INIT_ARRAY, DT_INIT_ARRAYSZ, "DT_INIT_ARRAY"),
                                     (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, "DT_PREINIT_ARRAY"),
                                     (DT_FINI_ARRAY, DT_FINI_ARRAYSZ, "DT_FINI_ARRAY")):
        start = elf.dyn_value(arr_tag)
        if start is None:
            continue
        size = elf.dyn_value(size_tag) or 0
        protected.append((start, start + size, label))
    for sec in elf.sections:
        if sec.name in (".init_array", ".preinit_array", ".fini_array", ".ctors", ".dtors") and sec.size:
            for slot in range(sec.addr, sec.end - 7, 8):
                value = _slot_value(elf, slot, reloc_values)
                if value not in (None, 0, 0xFFFFFFFFFFFFFFFF):
                    constructors.add(value)
        if sec.name in (".init", ".fini") and sec.size:
            constructors.add(sec.addr)
    for name in STARTUP_SYMBOLS:
        constructors.update(s.value for s in _symbols_named(elf, name))
    constructors.update(s.value for s in elf.symbols or [] if s.type == STT_GNU_IFUNC and s.value)
    protected.sort()

    ctx = Context(elf, relocated, relocs, reloc_values, protected, constructors)
    report.facts["relocations"] = len(relocated)

    # Symbols and the entry section.
    if elf.symbols is None:
        report.add("missing-symtab", ".symtab is absent; the binary is stripped and cannot be audited")
        return ctx
    entry = _unique_symbol(elf, opts.entry_symbol, "entry", report)
    handoff = _unique_symbol(elf, opts.handoff_symbol, "handoff", report)
    if entry is not None:
        ctx.entry_addr = entry.value
        if entry.value != elf.e_entry:
            report.add("entry-mismatch",
                       f"e_entry {elf.e_entry:#x} is not {opts.entry_symbol} ({entry.value:#x})",
                       elf.e_entry)
        if entry.type != STT_FUNC:
            report.add("entry-symbol-type", f"{opts.entry_symbol} is not STT_FUNC")
    if handoff is not None:
        ctx.handoff_addr = handoff.value
        if handoff.value == elf.e_entry:
            report.add("entry-is-handoff", f"e_entry is the handoff target {opts.handoff_symbol}",
                       elf.e_entry)
        if not 0 < handoff.shndx < len(elf.sections) or not elf.sections[handoff.shndx].flags & SHF_EXECINSTR:
            report.add("handoff-not-code", f"{opts.handoff_symbol} is not in an executable section")
        problems, _ok = _exec_mapping(elf, handoff.value, max(handoff.size, 1))
        if problems:
            report.add("handoff-segment", f"{opts.handoff_symbol}: {'; '.join(problems)}", handoff.value)
    if elf.e_entry in constructors:
        report.add("entry-is-constructor", "e_entry is a constructor or startup routine", elf.e_entry)

    if whole_binary(opts):
        code = sorted((s for s in elf.sections if _is_code_section(s)), key=lambda s: (s.addr, s.end))
        for sec in code:
            if sec.name != opts.entry_section:
                problems, offset_ok = _exec_mapping(elf, sec.addr, sec.size, sec.offset)
                if not offset_ok:
                    problems.append("its sh_offset is not the file offset the PT_LOAD maps at sh_addr")
                if problems:
                    report.add("section-mapping", f"{sec.name}: {'; '.join(problems)}", sec.addr)
        for a, b in zip(code, code[1:]):
            if b.addr < a.end:
                report.add("section-overlap", f"executable sections {a.name} and {b.name} overlap", b.addr)

    secs = elf.sections_named(opts.entry_section)
    if len(secs) != 1:
        report.add("entry-section-missing",
                   f"expected exactly one {opts.entry_section!r} section, found {len(secs)}")
        return ctx
    sec = secs[0]
    ctx.entry_section = sec
    if sec.type != SHT_PROGBITS or not sec.flags & SHF_ALLOC or not sec.flags & SHF_EXECINSTR \
            or sec.flags & SHF_WRITE or sec.size == 0:
        report.add("entry-section-flags", f"{sec.name} is not a non-empty read-only executable section",
                   sec.addr)
    problems, offset_ok = _exec_mapping(elf, sec.addr, sec.size, sec.offset)
    if problems:
        report.add("entry-section-segment",
                   f"{sec.name} is not inside one R+X, non-writable PT_LOAD: {'; '.join(problems)}", sec.addr)
    if not offset_ok:
        report.add("entry-section-mapping",
                   f"{sec.name} sh_offset {sec.offset:#x} is not the file offset its PT_LOAD maps at "
                   f"{sec.addr:#x}; the audited bytes are not the bytes the kernel runs", sec.addr)
    if entry is not None and (entry.shndx != sec.index or not sec.contains(entry.value)):
        report.add("entry-symbol-section", f"{opts.entry_symbol} is not inside {sec.name}", entry.value)
    if handoff is not None and sec.contains(handoff.value):
        report.add("handoff-in-entry-section",
                   f"{opts.handoff_symbol} lies inside {sec.name}; the handoff must leave the audited region",
                   handoff.value)
    for start, end, name in protected:
        if start < sec.end and sec.addr < end:
            report.add("entry-section-protected", f"{sec.name} overlaps {name}", sec.addr)
    lo = bisect.bisect_left(relocated, sec.addr - 7)
    if lo < len(relocated) and relocated[lo] < sec.end:
        report.add("reloc-in-readonly", f"a relocation targets {sec.name}", relocated[lo])

    # Optional success-edge gate write.
    if opts.allow_gate_write_symbol:
        gate = _unique_symbol(elf, opts.allow_gate_write_symbol, "gate write", report)
        if gate is not None:
            size = gate.size
            bad = []
            if gate.type != STT_OBJECT:
                bad.append("not STT_OBJECT")
            if size not in (1, 2, 4, 8):
                bad.append(f"size {size} is not 1, 2, 4 or 8")
            grm = map_range(elf, gate.value, gate.value + max(size, 1))
            if range_problems(grm, PF_R | PF_W, PF_X, file_backed=False, single=True):
                bad.append("not inside one writable, non-executable PT_LOAD")
            else:
                gseg = grm.segments[0]
                initial = bytes(elf.data[gseg.offset + a - gseg.vaddr] if a < gseg.vaddr + gseg.filesz else 0
                                for a in range(gate.value, gate.value + size))
                if any(initial):
                    bad.append("its initial value is not zero")
            if _overlaps_reloc(relocated, gate.value, max(size, 1)):
                bad.append("overlaps a relocation")
            if _protected_hit(protected, gate.value, max(size, 1)):
                bad.append("inside a protected section")
            for rg in opts.role_gates.values():
                if size in (1, 2, 4, 8) and rg.token >= 1 << (8 * size - 1):
                    bad.append(f"token {rg.token} for {rg.target!r} does not fit a {size}-byte gate")
            if bad:
                report.add("gate-symbol-invalid",
                           f"gate write symbol {gate.name!r}: {', '.join(bad)}", gate.value)
            else:
                ctx.gate_range = (gate.value, gate.value + size)
    return ctx


def _overlaps_reloc(relocated: List[int], addr: int, width: int) -> bool:
    i = bisect.bisect_left(relocated, addr - 7)
    return i < len(relocated) and relocated[i] < addr + width


def _protected_hit(protected: List[Tuple[int, int, str]], addr: int, width: int) -> Optional[str]:
    for start, end, name in protected:
        if start < addr + width and addr < end:
            return name
    return None


# --------------------------------------------------------------------------
# objdump listing parser
# --------------------------------------------------------------------------
@dataclasses.dataclass
class Insn:
    addr: int
    size: int
    raw: bytes
    prefixes: Tuple[str, ...]
    mnemonic: str
    operands: Tuple[str, ...]
    target: Optional[int]      # direct branch target
    comment_target: Optional[int]
    text: str

    @property
    def end(self) -> int:
        return self.addr + self.size


PREFIX_WORDS = {
    "lock", "rep", "repz", "repe", "repnz", "repne", "bnd", "notrack", "xacquire", "xrelease",
    "data16", "data32", "addr16", "addr32", "cs", "ds", "es", "ss", "fs", "gs", "{vex}", "{vex3}",
    "{evex}", "{disp32}", "{disp8}", "{load}", "{store}",
}
SECTION_RE = re.compile(r"^Disassembly of section (\S+):$")
LABEL_RE = re.compile(r"^[0-9a-f]+ <[^>]*>:$")
INSN_RE = re.compile(r"^ *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t(.*)$")
FILEHDR_RE = re.compile(r"^.*:\s+file format \S+$")
TARGET_RE = re.compile(r"^([0-9a-f]+)(?: <[^>]*>)?$")
COMMENT_RE = re.compile(r"^([0-9a-f]+)(?: <[^>]*>)?$")


def split_operands(text: str) -> Tuple[str, ...]:
    if not text:
        return ()
    out, depth, cur = [], 0, []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur).strip())
    return tuple(out)


def parse_insn_text(addr: int, raw: bytes, text: str) -> Insn:
    body, _, comment = text.partition("#")
    words = body.split()
    prefixes: List[str] = []
    while words and (words[0] in PREFIX_WORDS or words[0].startswith("rex")):
        prefixes.append(words.pop(0))
    mnemonic = words[0] if words else ""
    operand_text = " ".join(words[1:])
    for hint in (",pt", ",pn"):
        if mnemonic.endswith(hint):
            mnemonic = mnemonic[: -len(hint)]
    target = None
    operands: Tuple[str, ...]
    if _is_branch_mnemonic(mnemonic) and operand_text and not operand_text.startswith("*"):
        m = TARGET_RE.match(operand_text)
        if not m:
            raise AuditError("listing-parse", f"cannot parse branch target {operand_text!r} at {addr:#x}")
        target = int(m.group(1), 16)
        operands = (operand_text,)
    else:
        operands = split_operands(operand_text)
    comment_target = None
    comment = comment.strip()
    if comment:
        m = COMMENT_RE.match(comment)
        comment_target = int(m.group(1), 16) if m else None
    return Insn(addr, len(raw), raw, tuple(prefixes), mnemonic, operands, target, comment_target,
                text.strip())


def parse_listing(lines: Iterable[str]) -> Iterator[Tuple[str, Insn]]:
    """Yield ``(section, insn)`` from ``objdump -d -z -w --insn-width=16`` output."""
    section: Optional[str] = None
    for lineno, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        m = SECTION_RE.match(line)
        if m:
            section = m.group(1)
            continue
        if LABEL_RE.match(line):
            continue
        m = INSN_RE.match(line)
        if m and section is not None:
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            text = m.group(3).strip()
            if not text:
                raise AuditError("listing-parse", f"line {lineno}: instruction without mnemonic")
            yield section, parse_insn_text(int(m.group(1), 16), raw, text)
            continue
        if section is None and FILEHDR_RE.match(line):
            continue
        raise AuditError("listing-parse", f"line {lineno}: unexpected objdump output {line[:80]!r}")


class SectionCoverage:
    """Checks a section's listing is contiguous and byte-identical to the file."""

    def __init__(self, elf: Elf, sec: Section):
        self.sec = sec
        self.blob = elf.read(sec.offset, sec.size)
        self.cursor = sec.addr

    def feed(self, insn: Insn) -> None:
        if insn.addr != self.cursor:
            raise AuditError("listing-gap",
                             f"{self.sec.name}: expected instruction at {self.cursor:#x}, got {insn.addr:#x}")
        off = insn.addr - self.sec.addr
        if insn.size == 0 or off + insn.size > self.sec.size or self.blob[off:off + insn.size] != insn.raw:
            raise AuditError("listing-bytes-mismatch",
                             f"{self.sec.name}: listing bytes at {insn.addr:#x} differ from the ELF file")
        self.cursor = insn.end

    def finish(self) -> None:
        if self.cursor != self.sec.end:
            raise AuditError("listing-gap", f"{self.sec.name}: listing stops at {self.cursor:#x}, "
                                            f"section ends at {self.sec.end:#x}")


# --------------------------------------------------------------------------
# Instruction semantics
# --------------------------------------------------------------------------
JCC = {
    "jo", "jno", "jb", "jnae", "jc", "jae", "jnb", "jnc", "je", "jz", "jne", "jnz", "jbe", "jna",
    "ja", "jnbe", "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge", "jge", "jnl", "jle", "jng",
    "jg", "jnle", "jrcxz", "jecxz", "jcxz", "loop", "loope", "loopz", "loopne", "loopnz",
}
JMP = {"jmp", "jmpq"}
CALL = {"call", "callq"}
RET = {"ret", "retq"}
FORBIDDEN = {
    "int", "int1", "icebp", "int3", "into", "hlt", "iret", "iretd", "iretq", "iretw", "lret",
    "lretq", "lretl", "lretw", "ljmp", "lcall", "ljmpq", "lcallq", "sysret", "sysretq", "sysretl",
    "sysexit", "sysexitq", "sysexitl", "xbegin", "xabort", "xend", "ud0", "ud1", "ud1l", "ud1q",
    "ud1w", "(bad)", ".byte", "in", "out", "ins", "insb", "insw", "insl", "outs", "outsb", "outsw",
    "outsl", "cli", "sti", "swapgs", "rdfsbase", "wrfsbase", "rdgsbase", "wrgsbase", "vmcall",
    "vmmcall", "vmfunc", "enclu", "encls", "enclv", "tdcall", "seamcall", "wrmsr", "rdmsr",
    "callf", "jmpf", "uiret", "senduipi", "eretu", "erets",
}
LEGACY_SYSCALL = {"sysenter"}
TRAPS = {"hlt", "int3", "ud0", "ud1", "ud1l", "ud1q", "ud1w", "ud2"}
NOPS = {"nop", "nopw", "nopl"}
LEA = {"lea", "leaw", "leal", "leaq"}

# Condition-code spellings GNU objdump uses for jcc, setcc and cmovcc.
CC = ("o", "no", "b", "nae", "c", "ae", "nb", "nc", "e", "z", "ne", "nz", "be", "na", "a", "nbe",
      "s", "ns", "p", "pe", "np", "po", "l", "nge", "ge", "nl", "le", "ng", "g", "nle")
SUFFIX_WIDTH = {"b": 1, "w": 2, "l": 4, "q": 8}
# Integer instructions objdump may print with a b/w/l/q operand-size suffix.
SIZED_BASES = {
    "mov", "movabs", "add", "sub", "adc", "sbb", "and", "or", "xor", "cmp", "test", "inc", "dec",
    "neg", "not", "imul", "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "shld", "shrd",
    "bt", "bts", "btr", "btc", "bsf", "bsr", "lea", "push", "pop", "xchg",
}
# Zero/sign extension: mnemonic -> source (memory) operand width.
EXT_SRC = {
    "movzbl": 1, "movzbw": 1, "movzbq": 1, "movzwl": 2, "movzwq": 2,
    "movsbl": 1, "movsbw": 1, "movsbq": 1, "movswl": 2, "movswq": 2, "movslq": 4, "movsxd": 4,
}
# x86_64 baseline (SSE2) vector moves and integer compares: mnemonic -> memory operand width.
VECTOR_WIDTH = {
    "movdqu": 16, "movdqa": 16, "movaps": 16, "movups": 16, "movapd": 16, "movupd": 16, "movd": 4,
    "pxor": 16, "por": 16, "pand": 16, "pandn": 16, "pcmpeqb": 16, "pcmpeqw": 16, "pcmpeqd": 16,
    "pmovmskb": 16,
}
STRING_OPS = {base + sfx for base in ("stos", "lods", "movs", "cmps", "scas") for sfx in ("", "b", "w", "l", "q")}
CONVERT = {"cltq", "cltd", "cqto", "cwtl", "cbtw", "cwtd", "cdq", "cqo", "cdqe", "cwde"}
# The fail-closed allowlist of non-control-flow instructions the entry walk accepts.
# Anything else that is not a recognised branch, syscall or trap is ``unknown``.
PLAIN_MNEMONICS: FrozenSet[str] = frozenset(
    SIZED_BASES | {b + s for b in SIZED_BASES for s in SUFFIX_WIDTH} | set(EXT_SRC) | set(VECTOR_WIDTH)
    | STRING_OPS | CONVERT | NOPS | {"endbr64", "bswap", "cld"}
    | {"cmov" + cc for cc in CC} | {"set" + cc for cc in CC})
BIT_TEST = {"bt", "bts", "btr", "btc"}
SHIFTS = {"shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "shld", "shrd"}

# Instructions with only explicit register effects. Only these may sit between
# a syscall-number or exit-status load and the syscall that consumes it.
SAFE_WINDOW = {
    "mov", "movb", "movw", "movl", "movq", "movabs", "movzbl", "movzwl", "movzbw", "movzbq",
    "movzwq", "movsbl", "movswl", "movslq", "movsbw", "movsbq", "movswq", "movsxd", "lea", "add",
    "sub", "and", "or", "xor", "cmp", "test", "inc", "dec", "neg", "not", "shl", "shr", "sar",
    "sal", "rol", "ror", "adc", "sbb", "push", "pop", "nop", "nopw", "nopl", "endbr64", "bt",
    "bts", "btr", "btc", "imul",
}
NO_DEST = {"cmp", "test", "bt", "push", "nop", "nopw", "nopl", "endbr64"}
RAX = {"%rax", "%eax", "%ax", "%al", "%ah"}
RDI = {"%rdi", "%edi", "%di", "%dil"}
SEG_TLS_RE = re.compile(r"%[fg]s\b")
MEM_RE = re.compile(
    r"^(?:%(?P<seg>[a-z]s):)?(?P<disp>-?0x[0-9a-f]+|-?[0-9]+)?"
    r"(?:\((?P<base>%[a-z0-9]+)?(?:,(?P<index>%[a-z0-9]+)?(?:,(?P<scale>[1248]))?)?\))?$")

# General-purpose register families and widths, and vector register widths.
REG_FAMILY: Dict[str, str] = {}
REG_WIDTH: Dict[str, int] = {}
for _fam, _names in (("rax", ("rax", "eax", "ax", "al", "ah")), ("rbx", ("rbx", "ebx", "bx", "bl", "bh")),
                     ("rcx", ("rcx", "ecx", "cx", "cl", "ch")), ("rdx", ("rdx", "edx", "dx", "dl", "dh")),
                     ("rsi", ("rsi", "esi", "si", "sil")), ("rdi", ("rdi", "edi", "di", "dil")),
                     ("rbp", ("rbp", "ebp", "bp", "bpl")), ("rsp", ("rsp", "esp", "sp", "spl"))):
    for _name, _width in zip(_names, (8, 4, 2, 1, 1)):
        REG_FAMILY["%" + _name], REG_WIDTH["%" + _name] = _fam, _width
for _n in range(8, 16):
    for _sfx, _width in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
        REG_FAMILY[f"%r{_n}{_sfx}"], REG_WIDTH[f"%r{_n}{_sfx}"] = f"r{_n}", _width
for _n in range(16):
    REG_WIDTH[f"%xmm{_n}"], REG_WIDTH[f"%ymm{_n}"] = 16, 32
HIGH_BYTE_REGS = {"%ah", "%bh", "%ch", "%dh"}


def _is_branch_mnemonic(m: str) -> bool:
    return m in JMP or m in CALL or m in JCC or m in ("xbegin",)


def split_suffix(mnemonic: str) -> Tuple[str, Optional[int]]:
    """``("mov", 8)`` for ``movq``; ``(mnemonic, None)`` when there is no size suffix."""
    if len(mnemonic) > 1 and mnemonic[-1] in SUFFIX_WIDTH and mnemonic[:-1] in SIZED_BASES:
        return mnemonic[:-1], SUFFIX_WIDTH[mnemonic[-1]]
    return mnemonic, None


def classify(insn: Insn) -> str:
    m = insn.mnemonic
    if m in LEGACY_SYSCALL or (m == "int" and insn.operands in (("$0x80",),)):
        return "legacy-syscall"
    if m in FORBIDDEN:
        return "forbidden"
    if m == "syscall":
        return "syscall"
    if m == "ud2":
        return "ud2"
    if m in JMP or m in CALL:
        if not insn.operands or insn.operands[0].startswith("*") or insn.target is None:
            return "indirect"
        return "jmp" if m in JMP else "call"
    if m in JCC:
        return "jcc" if insn.target is not None else "indirect"
    if m in RET or m.startswith("ret"):
        return "ret" if m in RET else "forbidden"
    if m.startswith(("j", "call", "loop", "sys")):
        return "forbidden"
    if m in PLAIN_MNEMONICS:
        return "plain"
    return "unknown"


def access_width(insn: Insn) -> Optional[int]:
    """Byte width of ``insn``'s memory operand, or None when it cannot be pinned exactly."""
    m = insn.mnemonic
    if m in EXT_SRC:
        return EXT_SRC[m]
    if m in VECTOR_WIDTH:
        return VECTOR_WIDTH[m]
    if m.startswith("set") and m[3:] in CC:
        return 1
    base, width = split_suffix(m)
    if base in BIT_TEST and insn.operands and insn.operands[0] in REG_WIDTH:
        return None  # a register bit offset addresses memory beyond the operand
    if width is not None:
        return width
    if base in ("push", "pop"):
        return 8
    if base in SHIFTS:
        return None
    widths = {REG_WIDTH[op] for op in insn.operands if op in REG_WIDTH}
    return widths.pop() if len(widths) == 1 else None


@dataclasses.dataclass(frozen=True)
class MemOperand:
    seg: Optional[str]
    disp: int
    base: Optional[str]
    index: Optional[str]


def mem_operand(op: str) -> Optional[MemOperand]:
    op = op.lstrip("*")
    if not op or op.startswith("$") or (op.startswith("%") and ":" not in op and "(" not in op):
        return None
    m = MEM_RE.match(op)
    if not m:
        raise AuditError("listing-parse", f"cannot parse operand {op!r}")
    disp = int(m.group("disp"), 0) if m.group("disp") else 0
    return MemOperand(m.group("seg"), disp, m.group("base"), m.group("index"))


def _rip_target(insn: Insn, op: str) -> Optional[int]:
    try:
        mem = mem_operand(op)
    except AuditError:
        return None
    if mem is None or mem.base != "%rip":
        return None
    return (insn.end + mem.disp) & 0xFFFFFFFFFFFFFFFF


def _imm(op: str) -> Optional[int]:
    if not op.startswith("$"):
        return None
    try:
        return int(op[1:], 0)
    except ValueError:
        return None


def _defines(insn: Insn, aliases: Set[str]) -> Tuple[bool, Optional[int]]:
    """Return (writes register, constant value if the write is a known immediate)."""
    ops = insn.operands
    if insn.mnemonic in NO_DEST or not ops or ops[-1] not in aliases:
        return False, None
    full = {a for a in aliases if a.startswith(("%r", "%e"))}
    if insn.mnemonic in ("mov", "movl", "movq", "movabs") and len(ops) == 2 and ops[1] in full:
        return True, _imm(ops[0])
    if insn.mnemonic == "xor" and len(ops) == 2 and ops[0] == ops[1] and ops[1] in full:
        return True, 0
    return True, None


def block_constant(insns: List[Insn], i: int, aliases: Set[str], leaders: Set[int]) -> Optional[int]:
    """Immediate value of a register at ``insns[i]``, proven inside its basic block."""
    j = i - 1
    while j >= 0:
        if insns[j + 1].addr in leaders:
            return None
        cur = insns[j]
        if cur.mnemonic not in SAFE_WINDOW or cur.prefixes:
            return None
        if cur.mnemonic == "imul" and len(cur.operands) < 2:
            return None
        writes, value = _defines(cur, aliases)
        if writes:
            return value
        j -= 1
    return None


def _is_terminator(insn: Insn) -> bool:
    """Control never falls through ``insn`` to the next address."""
    return insn.mnemonic in JMP or insn.mnemonic in RET or insn.mnemonic in TRAPS


def _is_padding(insn: Insn) -> bool:
    return insn.mnemonic in NOPS or (insn.mnemonic == "xchg" and insn.operands == ("%ax", "%ax"))


def _flags_preserved(insn: Insn) -> bool:
    """``insn`` leaves RFLAGS unchanged."""
    m = insn.mnemonic
    base, _width = split_suffix(m)
    return (base in ("mov", "movabs", "lea", "push", "pop", "xchg", "not") or m in EXT_SRC
            or m in VECTOR_WIDTH or m in NOPS or m in CONVERT or m in ("endbr64", "bswap")
            or (m in STRING_OPS and not m.startswith(("cmps", "scas")))
            or (m.startswith("cmov") and m[4:] in CC) or (m.startswith("set") and m[3:] in CC))


def _kill_family(regs: FrozenSet[str], family: str) -> FrozenSet[str]:
    return frozenset(r for r in regs if REG_FAMILY.get(r) != family)


EXPLICIT_DEST_BASES = {
    "mov", "movabs", "lea", "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "shld", "shrd", "bts", "btr", "btc", "bsf",
    "bsr", "imul", "pop",
}


def _kill_written(insn: Insn, regs: FrozenSet[str]) -> FrozenSet[str]:
    """Drop register facts that ``insn`` may overwrite. Unknown effects drop all of them."""
    if not regs:
        return regs
    m = insn.mnemonic
    base, _width = split_suffix(m)
    ops = insn.operands
    if base in ("cmp", "test", "bt") or m in NOPS or m in ("endbr64", "cld"):
        return regs
    if base == "push":
        return _kill_family(regs, "rsp")
    explicit = (base in EXPLICIT_DEST_BASES or m in EXT_SRC or m in VECTOR_WIDTH or m == "bswap"
                or (m.startswith("cmov") and m[4:] in CC) or (m.startswith("set") and m[3:] in CC))
    if base == "imul" and len(ops) < 2:
        explicit = False  # one-operand imul writes rdx:rax implicitly
    if base == "pop":
        regs = _kill_family(regs, "rsp")
    if not explicit or not ops:
        return frozenset()
    dest = ops[-1]
    if dest in REG_FAMILY:
        return _kill_family(regs, REG_FAMILY[dest])
    return regs  # vector register or memory destination


# --------------------------------------------------------------------------
# Entry control-flow walk
# --------------------------------------------------------------------------
@dataclasses.dataclass
class FunctionState:
    start: int
    returns: bool = False
    callees: Set[int] = dataclasses.field(default_factory=set)


class EntryWalk:
    """Walk every path from ``e_entry``.

    A work item is ``(function, address, refusing)``. ``refusing`` is set once a
    path has executed ``exit_group`` without the ``ud2`` that must follow it; any
    such path that then reaches the handoff or leaves the entry section is a
    refusal falling through to application code.
    """

    def __init__(self, ctx: Context, opts: Options, insns: List[Insn], report: Report):
        self.ctx = ctx
        self.opts = opts
        self.report = report
        self.insns = insns
        self.index = {insn.addr: i for i, insn in enumerate(insns)}
        self.sec = ctx.entry_section
        assert self.sec is not None and ctx.handoff_addr is not None
        self.handoff = ctx.handoff_addr
        self.leaders: Set[int] = {ctx.elf.e_entry}
        for insn in insns:
            if insn.target is not None:
                self.leaders.add(insn.target)
        self.functions: Dict[int, FunctionState] = {}
        self.visited: Set[Tuple[int, int, bool]] = set()
        self.pending_returns: List[Tuple[int, int, int, bool]] = []  # (func, return addr, callee, refusing)
        self.handoff_edges: List[int] = []
        self.syscalls: List[Tuple[int, str]] = []
        self.reachable: Set[int] = set()
        self.allowed_tokens = {rg.token for rg in opts.role_gates.values()}
        self.gate_tokens: Set[int] = set()
        self.names: Dict[int, str] = {}
        for s in ctx.elf.symbols or []:
            if s.name and s.shndx != SHN_UNDEF and s.type in (STT_FUNC, STT_NOTYPE, STT_GNU_IFUNC):
                self.names.setdefault(s.value, s.name)

    def describe(self, addr: int) -> str:
        name = self.names.get(addr)
        return f"{name} ({addr:#x})" if name else f"{addr:#x}"

    def run(self) -> None:
        root = self.ctx.elf.e_entry
        if root not in self.index:
            if self.sec.contains(root):
                self.report.add("entry-misaligned", "e_entry is not an instruction boundary", root)
            else:
                self.report.add("entry-outside-section", f"e_entry is outside {self.sec.name}", root)
            return
        self.functions[root] = FunctionState(root)
        work: List[Tuple[int, int, bool]] = [(root, root, False)]
        while True:
            while work:
                item = work.pop()
                if item in self.visited:
                    continue
                self.visited.add(item)
                work.extend(self.step(*item))
            progressed = False
            for func, ret_addr, callee, refusing in self.pending_returns:
                if self.functions[callee].returns and (func, ret_addr, refusing) not in self.visited:
                    work.append((func, ret_addr, refusing))
                    progressed = True
            if not progressed:
                break
        self.check_recursion()
        self.scan_unreached_gate_refs()
        if not self.handoff_edges:
            self.report.add("no-handoff", f"no reachable direct jmp to {self.opts.handoff_symbol}")
        self.report.facts.update({
            "reachable_instructions": len(self.reachable),
            "functions": sorted(hex(f) for f in self.functions),
            "handoff_edges": sorted(hex(a) for a in self.handoff_edges),
            "syscalls": [{"addr": hex(a), "name": n} for a, n in sorted(self.syscalls)],
            "gate_tokens_written": sorted(self.gate_tokens),
        })

    def refusal_escape(self, addr: int, dest: int) -> None:
        self.report.add("refusal-fallthrough-to-app",
                        f"a refusal path continues after exit_group into {self.describe(dest)}; "
                        f"refusal must end in exit_group(3) + ud2 inside {self.sec.name}", addr)

    # -- one instruction ---------------------------------------------------
    def step(self, func: int, addr: int, refusing: bool) -> List[Tuple[int, int, bool]]:
        i = self.index.get(addr)
        if i is None:
            if self.sec.contains(addr):
                self.report.add("branch-misaligned", "control reaches a non-instruction boundary", addr)
            else:
                self.report.add("falls-off-entry-section",
                                f"control falls through out of {self.sec.name}", addr)
                if refusing:
                    self.refusal_escape(addr, addr)
            return []
        insn = self.insns[i]
        self.reachable.add(addr)
        root = func == self.ctx.elf.e_entry
        self.check_operands(insn, root)
        kind = classify(insn)
        fall = [(func, insn.end, refusing)]

        if kind == "legacy-syscall":
            self.report.add("legacy-syscall", f"legacy 32-bit syscall ABI: {insn.text}", addr)
            return []
        if kind == "forbidden":
            self.report.add("forbidden-instruction", f"instruction not allowed before validation: {insn.text}",
                            addr)
            return []
        if kind == "unknown":
            self.report.add("unknown-instruction",
                            f"instruction outside the verifier's allowlist: {insn.text}", addr)
            return []
        if kind == "indirect":
            self.report.add("indirect-branch", f"indirect control transfer: {insn.text}", addr)
            return []
        if kind == "ud2":
            if not refusing:
                self.report.add("bare-ud2", "ud2 reached without the immediately preceding exit_group(3)", addr)
            return []
        if kind == "ret":
            if root:
                self.report.add("root-ret", f"{self.opts.entry_symbol} itself may never ret", addr)
            else:
                self.functions[func].returns = True
            return []
        if kind == "syscall":
            return self.check_syscall(i, func, refusing)
        if kind in ("jmp", "jcc", "call"):
            target = insn.target
            assert target is not None
            leaves = target == self.handoff or not self.sec.contains(target)
            if leaves and refusing:
                self.refusal_escape(addr, target)
            if leaves and kind == "jcc":
                self.report.add("check-branch-to-app",
                                f"a conditional branch in the entry validator goes straight to "
                                f"{self.describe(target)}", addr)
            if target == self.handoff:
                if kind != "jmp":
                    self.report.add("handoff-not-jmp",
                                    f"{self.opts.handoff_symbol} must be entered by a direct jmp, not {insn.mnemonic}",
                                    addr)
                elif not root:
                    self.report.add("handoff-from-helper",
                                    f"{self.opts.handoff_symbol} handoff from a called helper", addr)
                elif not refusing:
                    self.handoff_edges.append(addr)
                return fall if kind == "jcc" else []
            if not self.target_ok(insn, target):
                return fall if kind == "jcc" else []
            if kind == "jmp":
                return [(func, target, refusing)]
            if kind == "jcc":
                return [(func, target, refusing)] + fall
            # call
            if target not in self.functions:
                self.functions[target] = FunctionState(target)
            self.functions[func].callees.add(target)
            self.pending_returns.append((func, insn.end, target, refusing))
            return [(target, target, refusing)]
        return fall

    def target_ok(self, insn: Insn, target: int) -> bool:
        if not self.sec.contains(target):
            self.report.add("branch-outside-entry",
                            f"{insn.mnemonic} leaves {self.sec.name} for {self.describe(target)} before validation",
                            insn.addr)
            return False
        if target in self.ctx.constructors:
            self.report.add("branch-to-constructor", f"{insn.mnemonic} targets a constructor", insn.addr)
            return False
        if target not in self.index:
            self.report.add("branch-misaligned", f"{insn.mnemonic} target {target:#x} is not an instruction",
                            insn.addr)
            return False
        return True

    # -- memory operands ---------------------------------------------------
    def check_operands(self, insn: Insn, root: bool) -> None:
        if any(p in ("fs", "gs") for p in insn.prefixes) or any(SEG_TLS_RE.search(op) for op in insn.operands):
            self.report.add("tls-access", f"%fs/%gs (TLS) access before validation: {insn.text}", insn.addr)
        if insn.target is not None or insn.mnemonic in NOPS:
            return
        for pos, op in enumerate(insn.operands):
            try:
                mem = mem_operand(op)
            except AuditError:
                self.report.add("operand-unparsed", f"operand {op!r} is not understood: {insn.text}",
                                insn.addr)
                continue
            if mem is None:
                continue
            if mem.base in ("%eip",):
                self.report.add("rip-eip", "32-bit %eip-relative operand", insn.addr)
                continue
            if mem.base is None and mem.index is None:
                self.report.add("absolute-memory", f"absolute memory operand needs a fixed address: {insn.text}",
                                insn.addr)
                continue
            if mem.base != "%rip":
                continue
            target = (insn.end + mem.disp) & 0xFFFFFFFFFFFFFFFF
            if insn.comment_target is not None and insn.comment_target != target:
                raise AuditError("listing-parse",
                                 f"RIP-relative target mismatch at {insn.addr:#x}: {insn.text}")
            width = 1 if insn.mnemonic in LEA else access_width(insn)
            if width is None:
                self.report.add("operand-width-unknown",
                                f"the byte width of this RIP-relative access cannot be pinned: {insn.text}",
                                insn.addr)
                continue
            self.check_rip_target(insn, pos, target, width, root)

    def check_rip_target(self, insn: Insn, pos: int, target: int, width: int, root: bool) -> None:
        ctx = self.ctx
        gate = ctx.gate_range
        if gate and target < gate[1] and gate[0] < target + width:
            self.check_gate_ref(insn, pos, target, width, root, record=True)
            return
        # Every byte of the operand, not just its endpoints, must be uniquely,
        # continuously mapped read-only and file-backed.
        rm = map_range(ctx.elf, target, target + width)
        if rm.invalid or rm.gap:
            self.report.add("rip-unmapped",
                            f"RIP-relative target {target:#x}+{width} is not continuously mapped by PT_LOAD",
                            insn.addr)
            if rm.invalid:
                return
        if rm.overlap:
            self.report.add("load-overlap",
                            f"two PT_LOAD segments map bytes of RIP-relative target {target:#x}+{width}", insn.addr)
        if any(s.flags & PF_W for s in rm.segments):
            self.report.add("writable-access",
                            f"RIP-relative access to writable data {target:#x}+{width} before validation",
                            insn.addr)
        if any(not s.flags & PF_R for s in rm.segments):
            self.report.add("rip-unreadable", f"RIP-relative target {target:#x}+{width} is not PF_R", insn.addr)
        if rm.not_file_backed:
            self.report.add("rip-not-file-backed",
                            f"RIP-relative target {target:#x}+{width} extends past its PT_LOAD p_filesz", insn.addr)
        if _overlaps_reloc(ctx.relocated, target, width):
            self.report.add("relocated-access",
                            f"RIP-relative access {target:#x}+{width} overlaps a relocated slot before relocation",
                            insn.addr)
        hit = _protected_hit(ctx.protected, target, width)
        if hit:
            self.report.add("protected-access", f"RIP-relative access into {hit} before validation", insn.addr)

    def check_gate_ref(self, insn: Insn, pos: int, target: int, width: int, root: bool, record: bool) -> None:
        """The gate object may only take one full-width immediate token right before the handoff."""
        gate = self.ctx.gate_range
        assert gate is not None
        ops = insn.operands
        base, _width = split_suffix(insn.mnemonic)
        imm = _imm(ops[0]) if len(ops) == 2 else None
        if base != "mov" or len(ops) != 2 or pos != 1 or imm is None:
            self.report.add("gate-write-misplaced",
                            "the gate symbol may only be written by an immediate mov store: " + insn.text,
                            insn.addr)
            return
        ok = True
        if target != gate[0] or width != gate[1] - gate[0]:
            self.report.add("gate-write-extent",
                            f"gate store covers {target:#x}+{width}; it must write exactly "
                            f"{gate[0]:#x}+{gate[1] - gate[0]}", insn.addr)
            ok = False
        if (self.allowed_tokens and imm not in self.allowed_tokens) or imm == 0:
            known = ", ".join(str(t) for t in sorted(self.allowed_tokens)) or "any non-zero value"
            self.report.add("gate-token-unknown", f"gate store writes {imm:#x}; allowed tokens: {known}",
                            insn.addr)
            ok = False
        nxt = self.index.get(insn.end)
        if not (root and nxt is not None and classify(self.insns[nxt]) == "jmp"
                and self.insns[nxt].target == self.handoff):
            self.report.add("gate-write-misplaced",
                            "the gate symbol may only be stored immediately before the "
                            f"{self.opts.handoff_symbol} jmp in {self.opts.entry_symbol}", insn.addr)
            ok = False
        if ok and record:
            self.gate_tokens.add(imm)

    def scan_unreached_gate_refs(self) -> None:
        """Gate references the walk did not reach must still have the success-edge form."""
        gate = self.ctx.gate_range
        if gate is None:
            return
        for insn in self.insns:
            if insn.addr in self.reachable or insn.target is not None:
                continue
            for pos, op in enumerate(insn.operands):
                target = _rip_target(insn, op)
                if target is None:
                    continue
                width = 1 if insn.mnemonic in LEA else (access_width(insn) or 64)
                if target < gate[1] and gate[0] < target + width:
                    self.check_gate_ref(insn, pos, target, width, root=True, record=False)

    # -- syscalls ----------------------------------------------------------
    def check_syscall(self, i: int, func: int, refusing: bool) -> List[Tuple[int, int, bool]]:
        insn = self.insns[i]
        nr = block_constant(self.insns, i, RAX, self.leaders)
        if nr is None:
            self.report.add("syscall-nonconstant",
                            "syscall number is not an immediate loaded into %eax/%rax in this basic block",
                            insn.addr)
            return []
        name = SYSCALL_ALLOWLIST.get(nr)
        if name is None:
            self.report.add("syscall-forbidden", f"syscall {nr} is not in the ADR 0101 entry allowlist",
                            insn.addr)
            return []
        self.syscalls.append((insn.addr, name))
        if nr != SYS_EXIT_GROUP:
            return [(func, insn.end, refusing)]
        status = block_constant(self.insns, i, RDI, self.leaders)
        if status != REFUSAL_STATUS:
            shown = "non-immediate" if status is None else str(status)
            self.report.add("exit-status", f"exit_group status is {shown}; entry refusal must be exactly 3",
                            insn.addr)
        nxt = self.index.get(insn.end)
        if nxt is None or self.insns[nxt].mnemonic != "ud2" or self.insns[nxt].prefixes:
            self.report.add("exit-without-ud2", "exit_group is not immediately followed by ud2", insn.addr)
            return [(func, insn.end, True)]  # follow where the refusal would go if exit_group returned
        self.reachable.add(insn.end)
        return []

    def check_recursion(self) -> None:
        state: Dict[int, int] = {}

        def visit(f: int) -> bool:
            state[f] = 1
            for callee in sorted(self.functions[f].callees):
                if state.get(callee) == 1:
                    return True
                if callee not in state and visit(callee):
                    return True
            state[f] = 2
            return False

        if visit(self.ctx.elf.e_entry):
            self.report.add("recursive-call", "the pre-validation call graph is recursive")


# --------------------------------------------------------------------------
# Reserved-path (gated symbol) and gate-object audit
# --------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class FlowState:
    """Must-facts at one point of a role-gate caller.

    ``regs``: registers that hold the full gate value. ``flags``: the token the
    last comparison tested the gate against (ZF set iff gate == token).
    ``eq``/``neq``: tokens the path has proven the gate equal / unequal to. The
    gate is written only at entry, so ``eq`` and ``neq`` survive calls.
    """
    regs: FrozenSet[str] = frozenset()
    flags: Optional[int] = None
    eq: FrozenSet[int] = frozenset()
    neq: FrozenSet[int] = frozenset()

    def meet(self, other: "FlowState") -> "FlowState":
        return FlowState(self.regs & other.regs, self.flags if self.flags == other.flags else None,
                         self.eq & other.eq, self.neq & other.neq)


@dataclasses.dataclass
class Guard:
    """An address control may enter only by an audited edge: a gated start or the entry section."""
    addr: int
    what: str
    fall_code: str                  # violation for a fallthrough or slide into ``addr``
    edge_code: str                  # violation for a reference into the padding before ``addr``
    body: Tuple[int, int]           # code that may reference its own padding
    zone_lo: int = 0                # lowest possible start of the padding window (ELF only)
    window_lo: int = 0              # start of the padding window [window_lo, addr)
    prev: Optional[Insn] = None     # last non-padding instruction ending at or before ``addr``
    straddle: Optional[Insn] = None
    starts: bool = False

    def owns(self, addr: int) -> bool:
        return self.body[0] <= addr < self.body[1]


class GatedAudit:
    """Whole-binary audit of reserved paths and of the entry gate object.

    * No direct edge or RIP-relative reference reaches a gated function except
      a direct call/jmp from its role-gate caller, and no relocated slot holds
      its address. No code may fall through into it: the last non-padding
      instruction before it, in address order across every executable section,
      must be a ``jmp``, ``ret`` or trap, or a trap must stop the padding in
      between. Nothing may reference that padding. The same holds for the start
      of the entry section.
    * Inside the caller, every path to the gated function must load the gate,
      compare it with that role's token and branch on equality.
    * Outside the entry section, the gate object is only read, by an approved
      caller, with a full-width load or compare. No relocated slot holds its
      address. Nothing outside the entry section references the entry section,
      and nothing enters a caller other than at its start.
    """

    def __init__(self, ctx: Context, opts: Options, report: Report):
        self.ctx = ctx
        self.opts = opts
        self.report = report
        self.entry_sec = ctx.entry_section
        self.gate = ctx.gate_range
        elf = ctx.elf
        funcs = sorted({(s.value, s.value + s.size) for s in elf.symbols or []
                        if s.type in (STT_FUNC, STT_GNU_IFUNC) and s.size and s.shndx != SHN_UNDEF})
        self.funcs = funcs
        self.starts = [lo for lo, _hi in funcs]
        self.max_len = max((hi - lo for lo, hi in funcs), default=0)
        self.names: Dict[Tuple[int, int], Set[str]] = {}
        for s in elf.symbols or []:
            if s.type in (STT_FUNC, STT_GNU_IFUNC) and s.size and s.shndx != SHN_UNDEF:
                self.names.setdefault((s.value, s.value + s.size), set()).add(s.name)
        self.gated: Dict[str, Tuple[int, int]] = {}
        for name in opts.gated_symbols:
            found = [s for s in _symbols_named(elf, name) if s.type == STT_FUNC and s.size]
            if len({(s.value, s.size) for s in found}) != 1:
                report.add("gated-symbol-missing", f"gated symbol {name!r} is not one sized STT_FUNC")
                continue
            self.gated[name] = (found[0].value, found[0].value + found[0].size)
        self.caller_gates: Dict[str, List[RoleGate]] = {}
        for rg in opts.role_gates.values():
            self.caller_gates.setdefault(rg.caller, []).append(rg)
        self.callers: Dict[str, Tuple[int, int]] = {}
        for caller in self.caller_gates:
            found = [s for s in _symbols_named(elf, caller) if s.type == STT_FUNC and s.size]
            if len({(s.value, s.size) for s in found}) != 1:
                report.add("gate-caller-missing", f"role gate caller {caller!r} is not one sized STT_FUNC")
                continue
            lo, hi = found[0].value, found[0].value + found[0].size
            if self.entry_sec is not None and lo < self.entry_sec.end and self.entry_sec.addr < hi:
                report.add("gate-caller-in-entry", f"role gate caller {caller!r} lies in {self.entry_sec.name}", lo)
                continue
            self.callers[caller] = (lo, hi)
        self.caller_insns: Dict[str, Dict[int, Insn]] = {c: {} for c in self.callers}
        self.edges: List[dict] = []
        # Every executable section, in address order. The listing covers each
        # one byte for byte, so together they are the whole decoded code.
        self.code = sorted((s for s in elf.sections if _is_code_section(s)), key=lambda s: (s.addr, s.end))
        self.code_names = {s.name for s in self.code}
        self.code_starts = [s.addr for s in self.code]
        # Addresses control may not fall or slide into: each gated start and
        # the entry section start.
        self.guards: List[Guard] = [Guard(lo, f"gated {name!r}", "gated-fallthrough", "gated-edge", (lo, hi))
                                    for name, (lo, hi) in sorted(self.gated.items())]
        if self.entry_sec is not None:
            sec = self.entry_sec
            self.guards.append(Guard(sec.addr, sec.name, "entry-section-reentered", "entry-section-reentered",
                                     (sec.addr, sec.end)))
        for g in self.guards:
            g.zone_lo = self.exec_run_start(g.addr)
        # References into a guard's zone, (source address, target), resolved
        # against the exact padding window once the whole listing is read.
        self.zone_src = array.array("Q")
        self.zone_dst = array.array("Q")

    def containing(self, addr: int) -> List[Tuple[int, int]]:
        i = bisect.bisect_right(self.starts, addr)
        out = []
        while i > 0 and self.funcs[i - 1][0] > addr - self.max_len:
            i -= 1
            lo, hi = self.funcs[i]
            if lo <= addr < hi:
                out.append((lo, hi))
        return out

    def gated_hit(self, addr: int) -> Optional[str]:
        for name, (lo, hi) in self.gated.items():
            if lo <= addr < hi:
                return name
        return None

    def in_entry(self, addr: int) -> bool:
        return self.entry_sec is not None and self.entry_sec.contains(addr)

    # -- fallthrough and padding slides ------------------------------------------
    def exec_run_start(self, addr: int) -> int:
        """Lowest address of the executable mapping that runs up to ``addr`` without a break.

        The run follows contiguous executable ``PT_LOAD`` segments down and
        stops at the end of any allocated non-code section below ``addr``. It
        bounds where padding that slides into ``addr`` can begin.
        """
        loads = [s for s in self.ctx.elf.loads() if s.memsz and s.flags & PF_X]
        lo = addr
        for _ in range(len(loads) + 1):
            below = [s.vaddr for s in loads if s.vaddr < lo <= s.vaddr + s.memsz]
            if not below:
                break
            lo = min(below)
        for sec in self.ctx.elf.sections:
            if sec.flags & SHF_ALLOC and not sec.flags & SHF_EXECINSTR and sec.size and lo < sec.end <= addr:
                lo = sec.end
        return lo

    def _byte(self, addr: int) -> Optional[int]:
        """The byte an executable mapping holds at ``addr``; None if unmapped, non-X or ambiguous."""
        segs = [s for s in self.ctx.elf.loads() if s.contains(addr)]
        if len(segs) != 1 or not segs[0].flags & PF_X:
            return None
        seg = segs[0]
        return self.ctx.elf.data[seg.offset + addr - seg.vaddr] if addr < seg.vaddr + seg.filesz else 0

    def slides(self, pos: int, end: int) -> bool:
        """Can execution that reaches ``pos`` run on to ``end`` without a trap or fault?

        ``pos`` is the end of the last non-padding instruction before ``end``,
        so what remains of listed code up to ``end`` is padding. Bytes between
        sections are read from the mapping: ``int3``, ``hlt`` and ``ud2`` stop
        execution, and so does an unmapped or non-executable byte. A single-byte
        ``nop`` slides; any other byte fails closed as a slide.
        """
        while pos < end:
            i = bisect.bisect_right(self.code_starts, pos) - 1
            if i >= 0 and pos < self.code[i].end:
                pos = min(self.code[i].end, end)
                continue
            segs = [s for s in self.ctx.elf.loads() if s.contains(pos)]
            if len(segs) > 1:
                return True  # an ambiguous mapping fails closed (also load-overlap)
            b = self._byte(pos)
            if b is None:
                return False  # unmapped or non-executable: execution faults here
            if b in (0xCC, 0xF4) or (b == 0x0F and pos + 1 < end and self._byte(pos + 1) == 0x0B):
                return False
            if b != 0x90:
                return True
            pos += 1
        return True

    def note_guards(self, insn: Insn) -> None:
        """Track, for every guard, the last non-padding instruction ending at or before it."""
        pad = _is_padding(insn)
        for g in self.guards:
            if insn.addr < g.addr < insn.end:
                g.straddle = insn
            elif insn.addr == g.addr:
                g.starts = True
            elif insn.end <= g.addr and not pad and (g.prev is None or insn.end > g.prev.end):
                g.prev = insn

    def check_slides(self) -> None:
        for g in self.guards:
            if g.straddle is not None:
                self.report.add(g.fall_code, f"{g.what} starts inside {g.straddle.text!r} at "
                                             f"{g.straddle.addr:#x}", g.addr)
            elif not g.starts:
                self.report.add(g.fall_code, f"{g.what} does not start at a listed instruction", g.addr)
            prev = g.prev
            g.window_lo = max(prev.end, g.zone_lo) if prev is not None else g.zone_lo
            if prev is not None and not _is_terminator(prev) and self.slides(prev.end, g.addr):
                self.report.add(g.fall_code, f"{prev.text!r} at {prev.addr:#x} can fall through "
                                             f"{'padding ' if prev.end < g.addr else ''}into {g.what}", g.addr)
        for src, dst in zip(self.zone_src, self.zone_dst):
            for g in self.guards:
                if g.window_lo <= dst < g.addr and not g.owns(src):
                    self.report.add(g.edge_code, f"code at {src:#x} reaches {dst:#x}, padding that slides "
                                                 f"into {g.what}", src)

    def note_zone_ref(self, insn: Insn, target: int) -> None:
        if any(g.zone_lo <= target < g.addr for g in self.guards):
            self.zone_src.append(insn.addr)
            self.zone_dst.append(target)

    # -- gate read forms -----------------------------------------------------
    def gate_load(self, insn: Insn) -> Optional[str]:
        """Register that receives the whole gate from ``mov``/``movz`` ``gate(%rip), %reg``."""
        gate = self.gate
        ops = insn.operands
        if gate is None or len(ops) != 2 or ops[1] not in REG_FAMILY or ops[1] in HIGH_BYTE_REGS \
                or _rip_target(insn, ops[0]) != gate[0]:
            return None
        size = gate[1] - gate[0]
        m = insn.mnemonic
        if m.startswith("movz") and EXT_SRC.get(m) == size:
            return ops[1]
        base, width = split_suffix(m)
        if base == "mov" and REG_WIDTH[ops[1]] == size and width in (None, size):
            return ops[1]
        return None

    def gate_compare(self, insn: Insn, regs: FrozenSet[str]) -> Optional[int]:
        """Token from ``cmp $TOKEN, %reg`` (reg holds the gate) or ``cmp $TOKEN, gate(%rip)``."""
        base, width = split_suffix(insn.mnemonic)
        ops = insn.operands
        if base != "cmp" or len(ops) != 2:
            return None
        imm = _imm(ops[0])
        gate = self.gate
        if imm is None or gate is None:
            return None
        size = gate[1] - gate[0]
        reg = ops[1]
        if reg in REG_FAMILY and reg not in HIGH_BYTE_REGS:
            # The loaded register holds the gate zero-extended; any low slice of it
            # at least as wide as the gate holds the same value.
            for held in regs:
                if REG_FAMILY[held] == REG_FAMILY[reg] and size <= REG_WIDTH[reg] <= REG_WIDTH[held]:
                    return imm
            return None
        if _rip_target(insn, ops[1]) == gate[0] and width == size:
            return imm
        return None

    # -- listing feed ----------------------------------------------------------
    def feed(self, section: str, insn: Insn) -> None:
        for caller, (lo, hi) in self.callers.items():
            if lo <= insn.addr < hi:
                self.caller_insns[caller][insn.addr] = insn
        if section in self.code_names:
            self.note_guards(insn)
        for pos, target, width in self.references(insn):
            self.check_reference(insn, pos, target, width)
            self.note_zone_ref(insn, target)

    @staticmethod
    def references(insn: Insn) -> List[Tuple[Optional[int], int, int]]:
        """``(operand position, address, byte width)`` for every address ``insn`` names."""
        if insn.target is not None:
            return [(None, insn.target, 1)]
        out: List[Tuple[Optional[int], int, int]] = []
        for pos, op in enumerate(insn.operands):
            target = _rip_target(insn, op)
            if target is not None:
                width = 1 if insn.mnemonic in LEA else (access_width(insn) or 64)
                out.append((pos, target, width))
        if insn.comment_target is not None and all(t != insn.comment_target for _p, t, _w in out):
            out.append((None, insn.comment_target, 64))
        return out

    def check_reference(self, insn: Insn, pos: Optional[int], target: int, width: int) -> None:
        in_entry = self.in_entry(insn.addr)
        gate = self.gate
        if gate and not in_entry and target < gate[1] and gate[0] < target + width:
            approved = any(lo <= insn.addr < hi for lo, hi in self.callers.values())
            read = target == gate[0] and ((pos == 0 and self.gate_load(insn) is not None)
                                          or (pos == 1 and self.gate_compare(insn, frozenset()) is not None))
            if not (approved and read):
                self.report.add("gate-reference",
                                "outside the entry section the gate may only be read, with a full-width "
                                f"load or compare, by a role-gate caller: {insn.text}", insn.addr)
        if self.entry_sec is not None and not in_entry and self.entry_sec.contains(target):
            self.report.add("entry-section-reentered",
                            f"code outside {self.entry_sec.name} references it: {insn.text}", insn.addr)
        for caller, (lo, hi) in self.callers.items():
            if lo < target < hi and not lo <= insn.addr < hi:
                self.report.add("role-gate-caller-entered-mid",
                                f"{insn.text!r} enters role-gate caller {caller!r} past its gate check",
                                insn.addr)
        name = self.gated_hit(target)
        if name is None:
            return
        lo, hi = self.gated[name]
        if lo <= insn.addr < hi:
            return  # internal edge
        owners = self.containing(insn.addr)
        rg = self.opts.role_gates.get(name)
        approved_names = {rg.caller} if rg else set()
        labels = sorted(n for o in owners for n in self.names.get(o, ()))
        self.edges.append({"from": hex(insn.addr), "callers": labels, "to": name, "insn": insn.mnemonic})
        if not owners:
            self.report.add("gated-edge-unattributed",
                            f"edge to gated {name!r} from code outside every sized function", insn.addr)
        elif not all(self.names.get(o, set()) & approved_names for o in owners):
            self.report.add("gated-edge",
                            f"unapproved {insn.mnemonic} edge from {'/'.join(labels)} to gated {name!r}",
                            insn.addr)
        elif insn.target is None:
            self.report.add("role-gate-address-taken",
                            f"role-gate caller takes the address of gated {name!r}: {insn.text}", insn.addr)
        elif insn.target != lo:
            self.report.add("gated-edge", f"edge into the middle of gated {name!r}: {insn.text}", insn.addr)

    # -- role-gate caller dataflow ---------------------------------------------
    def update(self, insn: Insn, st: FlowState) -> FlowState:
        token = self.gate_compare(insn, st.regs)
        if token is not None:
            flags: Optional[int] = token
        else:
            flags = st.flags if _flags_preserved(insn) else None
        regs = _kill_written(insn, st.regs)
        loaded = self.gate_load(insn)
        if loaded is not None:
            regs = regs | {loaded}
        return FlowState(frozenset(regs), flags, st.eq, st.neq)

    def flow_edges(self, insn: Insn, st: FlowState, caller: str, lo: int, hi: int) -> List[Tuple[int, FlowState]]:
        kind = classify(insn)
        if kind == "indirect":
            self.report.add("role-gate-indirect",
                            f"indirect control transfer in role-gate caller {caller!r}: {insn.text}", insn.addr)
            return []
        if kind in ("ret", "ud2") or insn.mnemonic in TRAPS:
            return []
        if kind in ("forbidden", "legacy-syscall"):
            self.report.add("role-gate-unsupported",
                            f"role-gate caller {caller!r} uses an unsupported instruction: {insn.text}", insn.addr)
            return []
        if kind == "unknown":
            # The dataflow only models the allowlisted instructions; anything else fails closed.
            self.report.add("role-gate-caller-unknown-instruction",
                            f"role-gate caller {caller!r} uses an instruction outside the verifier's "
                            f"allowlist: {insn.text}", insn.addr)
            return []
        target = insn.target
        if kind == "jmp":
            assert target is not None
            return [(target, st)]
        if kind == "call":
            assert target is not None
            after = FlowState(eq=st.eq, neq=st.neq)  # the callee may clobber registers and flags
            return [(target, FlowState() if lo <= target < hi else st), (insn.end, after)]
        if kind == "jcc":
            assert target is not None
            if insn.mnemonic.startswith("loop") or insn.mnemonic in ("jrcxz", "jecxz", "jcxz"):
                st = FlowState(frozenset(r for r in st.regs if REG_FAMILY.get(r) != "rcx"), st.flags,
                               st.eq, st.neq)
            taken = fall = st
            if st.flags is not None and insn.mnemonic in ("je", "jz", "jne", "jnz"):
                eq_side = dataclasses.replace(st, eq=st.eq | {st.flags})
                ne_side = dataclasses.replace(st, neq=st.neq | {st.flags})
                taken, fall = (eq_side, ne_side) if insn.mnemonic in ("je", "jz") else (ne_side, eq_side)
            return [(target, taken), (insn.end, fall)]
        if kind == "syscall":
            return [(insn.end, FlowState(eq=st.eq, neq=st.neq))]
        return [(insn.end, self.update(insn, st))]

    def check_caller(self, caller: str, lo: int, hi: int) -> None:
        insns = self.caller_insns[caller]
        states: Dict[int, FlowState] = {lo: FlowState()}
        work = [lo]
        while work:
            addr = work.pop()
            insn = insns.get(addr)
            if insn is None:
                self.report.add("role-gate-cfg",
                                f"control in role-gate caller {caller!r} reaches a non-instruction boundary", addr)
                continue
            for dest, st in self.flow_edges(insn, states[addr], caller, lo, hi):
                if lo <= dest < hi:
                    old = states.get(dest)
                    new = st if old is None else old.meet(st)
                    if new != old:
                        states[dest] = new
                        work.append(dest)
        for addr, insn in sorted(insns.items()):
            if insn.target is None:
                continue
            name = self.gated_hit(insn.target)
            rg = self.opts.role_gates.get(name) if name else None
            if rg is None or rg.caller != caller:
                continue  # unapproved edges are reported as gated-edge
            if addr not in states:
                self.report.add("role-gate-unreached",
                                f"edge to {name!r} in {caller!r} is not reachable from the caller's entry "
                                "and so is not shown to follow the gate check", addr)
                continue
            for dest, st in self.flow_edges(insn, states[addr], caller, lo, hi):
                if dest != insn.target:
                    continue
                if rg.token in st.eq:
                    continue
                if rg.token in st.neq:
                    code, why = "role-gate-inequal-branch", f"on the branch where the gate is not {rg.token}"
                elif st.eq:
                    code, why = ("role-gate-wrong-token",
                                 f"after checking token(s) {sorted(st.eq)} instead of {rg.token}")
                else:
                    code, why = "role-gate-unchecked", f"without proving the gate equals {rg.token}"
                self.report.add(code, f"{caller!r} reaches gated {name!r} {why}", addr)

    def finish(self) -> None:
        gate = self.gate
        self.check_slides()
        for off, values in sorted(self.ctx.reloc_values.items()):
            for value in values:
                if value is None:
                    self.report.add("gated-slot-unresolved",
                                    "a relocated slot's value cannot be resolved, so it may hold a gated address",
                                    off)
                    continue
                name = self.gated_hit(value)
                if name:
                    self.report.add("gated-address-in-data",
                                    f"relocated data slot holds the address of gated {name!r}", off)
                if gate and gate[0] <= value < gate[1]:
                    self.report.add("gate-address-in-data", "relocated data slot holds the gate's address", off)
                if self.in_entry(value):
                    self.report.add("entry-section-reentered",
                                    f"relocated data slot points into {self.entry_sec.name}", off)
                for g in self.guards:
                    if g.window_lo <= value < g.addr:
                        code = "gated-address-in-data" if g.edge_code == "gated-edge" else g.edge_code
                        self.report.add(code, f"relocated data slot points into the padding before {g.what}",
                                        off)
                for caller, (lo, hi) in self.callers.items():
                    if lo < value < hi:
                        self.report.add("role-gate-caller-entered-mid",
                                        f"relocated data slot points inside role-gate caller {caller!r}", off)
        for caller, (lo, hi) in self.callers.items():
            self.check_caller(caller, lo, hi)
        self.report.facts["gated_edges"] = self.edges


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------
def required_sections(ctx: Context, opts: Options) -> List[Section]:
    if whole_binary(opts):
        return [s for s in ctx.elf.sections if _is_code_section(s)]
    return [ctx.entry_section] if ctx.entry_section else []


def audit(data: bytes, listing: Optional[Iterable[str]], opts: Options) -> Report:
    """Audit ``data`` (ELF bytes) with its objdump ``listing``. Raises AuditError."""
    validate_options(opts)
    report = Report()
    elf = parse_elf(data)
    ctx = check_elf(elf, opts, report)
    report.facts["e_entry"] = hex(elf.e_entry)
    walkable = (ctx.entry_section is not None and ctx.handoff_addr is not None
                and ctx.entry_addr is not None and elf.symbols is not None)
    whole = whole_binary(opts)
    if not walkable and not whole:
        return report
    if listing is None:
        raise AuditError("disassembler-unavailable", "a disassembly listing is required for the code walk")
    needed = {s.name: s for s in required_sections(ctx, opts)}
    coverage: Dict[str, SectionCoverage] = {}
    seen: Set[str] = set()
    entry_insns: List[Insn] = []
    gated = GatedAudit(ctx, opts, report) if whole else None
    current: Optional[str] = None
    for section, insn in parse_listing(listing):
        if section != current:
            if section in seen:
                raise AuditError("listing-parse", f"section {section} appears twice in the listing")
            seen.add(section)
            current = section
            if section in needed:
                if len(ctx.elf.sections_named(section)) != 1:
                    raise AuditError("listing-parse", f"ambiguous section name {section} in the listing")
                coverage[section] = SectionCoverage(elf, needed[section])
        if section in coverage:
            coverage[section].feed(insn)
        if ctx.entry_section is not None and section == ctx.entry_section.name:
            entry_insns.append(insn)
        if gated is not None:
            gated.feed(section, insn)
    for name in needed:
        if name not in coverage:
            raise AuditError("listing-section-missing", f"listing does not contain section {name}")
        coverage[name].finish()
    if walkable:
        walk = EntryWalk(ctx, opts, entry_insns, report)
        walk.run()
        if ctx.gate_range is not None:
            for rg in opts.role_gates.values():
                if rg.token not in walk.gate_tokens:
                    report.add("gate-token-unwritten",
                               f"no reachable success edge of {opts.entry_symbol} writes token {rg.token} "
                               f"for {rg.target!r}")
    if gated is not None:
        gated.finish()
    return report


def objdump_command(objdump: str, path: str, sections: Sequence[str]) -> List[str]:
    cmd = [objdump, "-d", "-z", "-w", "--insn-width=16"]
    for name in sections:
        cmd += ["-j", name]
    return cmd + ["--", path]


def run_objdump(objdump: str, path: str, sections: Sequence[str], timeout: float = 300.0) -> List[str]:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "")}
    try:
        proc = subprocess.run(objdump_command(objdump, path, sections), env=env, capture_output=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError("disassembler-failed", f"{objdump}: {exc.__class__.__name__}") from None
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        raise AuditError("disassembler-failed", f"{objdump} exited {proc.returncode}: {tail[0][:200]}")
    return proc.stdout.decode("utf-8", "replace").splitlines()


def parse_role_gates(values: Sequence[str]) -> Dict[str, RoleGate]:
    out: Dict[str, RoleGate] = {}
    for value in values:
        target, sep, rest = value.partition("=")
        caller, sep2, token_text = rest.rpartition(":")
        if not sep or not sep2 or not target or not caller or not token_text:
            raise AuditError("bad-arguments", f"--role-gate expects TARGET=CALLER:TOKEN, got {value!r}")
        try:
            token = int(token_text, 0)
        except ValueError:
            raise AuditError("bad-arguments", f"--role-gate token {token_text!r} is not an integer") from None
        if target in out:
            raise AuditError("bad-arguments", f"--role-gate names {target!r} twice")
        out[target] = RoleGate(target, caller, token)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="verify_entry.py",
        description="Audit the pre-validation entry of an x86_64 Linux static PIE (ADR 0101 Proof 3).")
    p.add_argument("binary", help="ELF file to audit")
    p.add_argument("--entry-symbol", default="_arx_entry")
    p.add_argument("--handoff-symbol", default="_start")
    p.add_argument("--entry-section", default=".text.arx_entry")
    p.add_argument("--allow-gate-write-symbol", default=None, metavar="SYM",
                   help="the zero-initialised gate object the entry may set to a role token "
                        "immediately before the handoff jmp")
    p.add_argument("--gated-symbol", action="append", default=[], metavar="SYM",
                   help="reserved function reachable only through its role gate (repeatable)")
    p.add_argument("--role-gate", action="append", default=[], metavar="TARGET=CALLER:TOKEN",
                   help="gated TARGET runs only from CALLER after the gate equals TOKEN (repeatable)")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--objdump", default=None, help="GNU objdump to run (default: objdump on PATH)")
    src.add_argument("--disassembly", default=None, metavar="FILE",
                     help="precomputed 'objdump -d -z -w --insn-width=16' listing")
    p.add_argument("--json", action="store_true", help="print a machine-readable JSON report")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    result: dict
    try:
        opts = Options(args.entry_symbol, args.handoff_symbol, args.entry_section,
                       args.allow_gate_write_symbol, tuple(args.gated_symbol),
                       parse_role_gates(args.role_gate))
        if not opts.entry_section:
            raise AuditError("bad-arguments", "--entry-section must name a section")
        validate_options(opts)
        with open(args.binary, "rb") as fh:
            data = fh.read()
        if args.disassembly is not None:
            with open(args.disassembly, encoding="utf-8") as fh:
                listing: Optional[List[str]] = fh.read().splitlines()
        else:
            objdump = args.objdump or shutil.which("objdump")
            if not objdump:
                raise AuditError("disassembler-unavailable", "GNU objdump not found; pass --objdump or --disassembly")
            sections = [] if whole_binary(opts) else [opts.entry_section]
            listing = run_objdump(objdump, args.binary, sections)
        report = audit(data, listing, opts)
        result = {"binary": os.path.basename(args.binary), **report.as_json()}
        status = EXIT_PASS if report.ok else EXIT_VIOLATION
        lines = [v.human() for v in sorted(report.violations)]
    except AuditError as exc:
        result = {"binary": os.path.basename(args.binary), "ok": False,
                  "error": {"code": exc.code, "detail": exc.detail}}
        status = EXIT_ERROR
        lines = [f"ERROR {exc.code}: {exc.detail}"]
    except OSError as exc:
        result = {"binary": os.path.basename(args.binary), "ok": False,
                  "error": {"code": "io-error", "detail": exc.__class__.__name__}}
        status = EXIT_ERROR
        lines = [f"ERROR io-error: {exc.__class__.__name__}"]
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for line in lines:
            print(line, file=sys.stderr)
        print(f"verify_entry: {'PASS' if status == EXIT_PASS else 'FAIL'} {result['binary']}")
    return status


if __name__ == "__main__":
    sys.exit(main())
