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

The verifier fails closed. Any construct it does not positively understand is
a violation. Exit status 0 means every check passed, 1 means at least one
violation, and 2 means the input could not be audited (malformed ELF, missing
or inconsistent disassembly, bad arguments).

What a pass does and does not establish is documented in ``README.md`` next to
this file.
"""
from __future__ import annotations

import argparse
import bisect
import dataclasses
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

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
    addend: Optional[int]
    source: str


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

    def load_at(self, addr: int) -> Optional[Segment]:
        for seg in self.loads():
            if seg.contains(addr):
                return seg
        return None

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
@dataclasses.dataclass
class Options:
    entry_symbol: str = "_arx_entry"
    handoff_symbol: str = "_start"
    entry_section: str = ".text.arx_entry"
    allow_gate_write_symbol: Optional[str] = None
    gated_symbols: Sequence[str] = ()
    role_gate_callers: Dict[str, Set[str]] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class Context:
    """Facts the ELF layer hands to the machine-code walk."""
    elf: Elf
    relocated: List[int]                       # sorted relocated slot addresses
    relocs: List[Reloc]
    protected: List[Tuple[int, int, str]]      # [start, end) ranges the entry must not touch
    constructors: Set[int]                     # constructor / startup code addresses
    entry_addr: Optional[int] = None
    handoff_addr: Optional[int] = None
    entry_section: Optional[Section] = None
    gate_range: Optional[Tuple[int, int]] = None


def _read_relocs(elf: Elf, offset: int, size: int, entsize: int, rela: bool, source: str) -> List[Reloc]:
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
        out.append(Reloc(r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend, source))
    return out


def _read_relr(elf: Elf, offset: int, size: int, source: str) -> List[Reloc]:
    if size % 8:
        raise AuditError("malformed-elf", f"{source}: size is not a multiple of 8")
    out: List[Reloc] = []
    blob = elf.read(offset, size)
    base: Optional[int] = None
    for i in range(0, size, 8):
        (entry,) = struct.unpack_from("<Q", blob, i)
        if entry & 1 == 0:
            out.append(Reloc(entry, R_X86_64_RELATIVE, 0, None, source))
            base = entry + 8
        else:
            if base is None:
                raise AuditError("malformed-elf", f"{source}: bitmap before first address entry")
            for bit in range(1, 64):
                if entry >> bit & 1:
                    out.append(Reloc(base + (bit - 1) * 8, R_X86_64_RELATIVE, 0, None, source))
            base += 63 * 8
    return out


def collect_relocations(elf: Elf, report: Report) -> List[Reloc]:
    relocs: List[Reloc] = []
    dyn_tables: Set[int] = set()
    if elf.dynamic is not None:
        for tag in (DT_RELA, DT_REL, DT_RELR, DT_JMPREL):
            dyn_tables.update(elf.dyn_values(tag))
        for addr_tag, size_tag, ent_tag, rela, name in (
                (DT_RELA, DT_RELASZ, DT_RELAENT, True, "DT_RELA"),
                (DT_REL, DT_RELSZ, DT_RELENT, False, "DT_REL")):
            addr = elf.dyn_value(addr_tag)
            if addr is None:
                continue
            size = elf.dyn_value(size_tag) or 0
            ent = elf.dyn_value(ent_tag)
            relocs += _read_relocs(elf, elf.vaddr_to_offset(addr, size), size,
                                   ent if ent is not None else (24 if rela else 16), rela, name)
        relr = elf.dyn_value(DT_RELR)
        if relr is not None:
            size = elf.dyn_value(DT_RELRSZ) or 0
            if (elf.dyn_value(DT_RELRENT) or 8) != 8:
                raise AuditError("malformed-elf", "DT_RELRENT != 8")
            relocs += _read_relr(elf, elf.vaddr_to_offset(relr, size), size, "DT_RELR")
        jmprel = elf.dyn_value(DT_JMPREL)
        if jmprel is not None or elf.dyn_value(DT_PLTRELSZ):
            report.add("dt-jmprel", "DT_JMPREL/PLT relocations are present; lazy or PLT binding is forbidden")
            if jmprel is not None:
                size = elf.dyn_value(DT_PLTRELSZ) or 0
                relocs += _read_relocs(elf, elf.vaddr_to_offset(jmprel, size), size, 24, True,
                                       "DT_JMPREL")
    for sec in elf.sections:
        if sec.type not in (SHT_RELA, SHT_REL, SHT_RELR):
            continue
        if not sec.flags & SHF_ALLOC:
            report.add("static-reloc-section",
                       f"non-allocated relocation section {sec.name!r} in a final executable")
            continue
        if sec.addr in dyn_tables:
            continue  # already read through the dynamic table
        if sec.type == SHT_RELR:
            relocs += _read_relr(elf, sec.offset, sec.size, sec.name)
        else:
            rela = sec.type == SHT_RELA
            relocs += _read_relocs(elf, sec.offset, sec.size, sec.entsize, rela, sec.name)
    return relocs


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


def _slot_value(elf: Elf, addr: int, by_offset: Dict[int, Reloc]) -> Optional[int]:
    reloc = by_offset.get(addr)
    if reloc is not None and reloc.addend is not None:
        return reloc.addend
    try:
        (value,) = struct.unpack("<Q", elf.read(elf.vaddr_to_offset(addr, 8), 8))
    except AuditError:
        return None
    return value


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
    stacks = [s for s in elf.segments if s.type == PT_GNU_STACK]
    if not stacks:
        report.add("missing-gnu-stack", "PT_GNU_STACK is absent; x86_64 defaults to an executable stack")
    elif any(s.flags & PF_X for s in stacks):
        report.add("exec-stack", "PT_GNU_STACK requests an executable stack")

    # Dynamic section.
    if elf.dynamic is not None:
        for tag, _val in elf.dynamic:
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
        if not any(s.type == PT_GNU_RELRO for s in elf.segments):
            report.add("missing-relro", "PT_GNU_RELRO is absent (full RELRO required)")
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
        seg = elf.load_at(r.offset)
        if seg is None or not seg.flags & PF_W or seg.flags & PF_X:
            report.add("reloc-in-readonly", f"{r.source} relocation target is not writable data",
                       r.offset)
    relocated = sorted({r.offset for r in relocs})
    by_offset = {r.offset: r for r in relocs}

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
    if elf.dynamic is not None:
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
                value = _slot_value(elf, slot, by_offset)
                if value not in (None, 0, 0xFFFFFFFFFFFFFFFF):
                    constructors.add(value)
        if sec.name in (".init", ".fini") and sec.size:
            constructors.add(sec.addr)
    for name in STARTUP_SYMBOLS:
        constructors.update(s.value for s in _symbols_named(elf, name))
    constructors.update(s.value for s in elf.symbols or [] if s.type == STT_GNU_IFUNC and s.value)
    protected.sort()

    ctx = Context(elf, relocated, relocs, protected, constructors)
    report.facts["relocations"] = len(relocs)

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
    if elf.e_entry in constructors:
        report.add("entry-is-constructor", "e_entry is a constructor or startup routine", elf.e_entry)
    for name in STARTUP_SYMBOLS:
        if any(s.value == elf.e_entry for s in _symbols_named(elf, name)):
            report.add("entry-is-constructor", f"e_entry is the startup symbol {name}", elf.e_entry)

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
    seg = elf.load_at(sec.addr)
    if seg is None or seg.flags & PF_W or not seg.flags & PF_X \
            or sec.end > seg.vaddr + seg.filesz:
        report.add("entry-section-segment", f"{sec.name} is not inside one R+X, non-writable PT_LOAD",
                   sec.addr)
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
            gseg = elf.load_at(gate.value)
            size = max(gate.size, 1)
            bad = []
            if gate.type != STT_OBJECT:
                bad.append("not STT_OBJECT")
            if gseg is None or not gseg.flags & PF_W:
                bad.append("not in a writable PT_LOAD")
            if _overlaps_reloc(relocated, gate.value, size):
                bad.append("overlaps a relocation")
            if _protected_hit(protected, gate.value, size):
                bad.append("inside a protected section")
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


def _is_branch_mnemonic(m: str) -> bool:
    return m in JMP or m in CALL or m in JCC or m in ("xbegin",)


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
    return "plain"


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
    if insn.mnemonic in ("xor", "xorl", "xorq") and len(ops) == 2 and ops[0] == ops[1] and ops[1] in full:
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


# --------------------------------------------------------------------------
# Entry control-flow walk
# --------------------------------------------------------------------------
@dataclasses.dataclass
class FunctionState:
    start: int
    returns: bool = False
    callees: Set[int] = dataclasses.field(default_factory=set)


class EntryWalk:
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
        self.visited: Set[Tuple[int, int]] = set()
        self.pending_returns: List[Tuple[int, int, int]] = []  # (func, return addr, callee)
        self.handoff_edges: List[int] = []
        self.syscalls: List[Tuple[int, str]] = []
        self.reachable: Set[int] = set()

    def run(self) -> None:
        root = self.ctx.elf.e_entry
        if root not in self.index:
            if self.sec.contains(root):
                self.report.add("entry-misaligned", "e_entry is not an instruction boundary", root)
            else:
                self.report.add("entry-outside-section", f"e_entry is outside {self.sec.name}", root)
            return
        self.functions[root] = FunctionState(root)
        work: List[Tuple[int, int]] = [(root, root)]
        while True:
            while work:
                func, addr = work.pop()
                if (func, addr) in self.visited:
                    continue
                self.visited.add((func, addr))
                work.extend(self.step(func, addr))
            progressed = False
            for func, ret_addr, callee in self.pending_returns:
                if self.functions[callee].returns and (func, ret_addr) not in self.visited:
                    work.append((func, ret_addr))
                    progressed = True
            if not progressed:
                break
        self.check_recursion()
        if not self.handoff_edges:
            self.report.add("no-handoff", f"no reachable direct jmp to {self.opts.handoff_symbol}")
        self.report.facts.update({
            "reachable_instructions": len(self.reachable),
            "functions": sorted(hex(f) for f in self.functions),
            "handoff_edges": sorted(hex(a) for a in self.handoff_edges),
            "syscalls": [{"addr": hex(a), "name": n} for a, n in sorted(self.syscalls)],
        })

    # -- one instruction ---------------------------------------------------
    def step(self, func: int, addr: int) -> List[Tuple[int, int]]:
        i = self.index.get(addr)
        if i is None:
            if self.sec.contains(addr):
                self.report.add("branch-misaligned", "control reaches a non-instruction boundary", addr)
            else:
                self.report.add("falls-off-entry-section",
                                f"control falls through out of {self.sec.name}", addr)
            return []
        insn = self.insns[i]
        self.reachable.add(addr)
        root = func == self.ctx.elf.e_entry
        self.check_operands(insn, root)
        kind = classify(insn)
        fall = [(func, insn.end)]

        if kind == "legacy-syscall":
            self.report.add("legacy-syscall", f"legacy 32-bit syscall ABI: {insn.text}", addr)
            return []
        if kind == "forbidden":
            self.report.add("forbidden-instruction", f"instruction not allowed before validation: {insn.text}",
                            addr)
            return []
        if kind == "indirect":
            self.report.add("indirect-branch", f"indirect control transfer: {insn.text}", addr)
            return []
        if kind == "ud2":
            self.report.add("bare-ud2", "ud2 reached without the immediately preceding exit_group(3)", addr)
            return []
        if kind == "ret":
            if root:
                self.report.add("root-ret", f"{self.opts.entry_symbol} itself may never ret", addr)
            else:
                self.functions[func].returns = True
            return []
        if kind == "syscall":
            return self.check_syscall(i, func)
        if kind in ("jmp", "jcc", "call"):
            target = insn.target
            assert target is not None
            if target == self.handoff:
                if kind != "jmp":
                    self.report.add("handoff-not-jmp",
                                    f"{self.opts.handoff_symbol} must be entered by a direct jmp, not {insn.mnemonic}",
                                    addr)
                elif not root:
                    self.report.add("handoff-from-helper",
                                    f"{self.opts.handoff_symbol} handoff from a called helper", addr)
                else:
                    self.handoff_edges.append(addr)
                return fall if kind == "jcc" else []
            if not self.target_ok(insn, target):
                return fall if kind == "jcc" else []
            if kind == "jmp":
                return [(func, target)]
            if kind == "jcc":
                return [(func, target)] + fall
            # call
            if target not in self.functions:
                self.functions[target] = FunctionState(target)
            self.functions[func].callees.add(target)
            self.pending_returns.append((func, insn.end, target))
            return [(target, target)]
        return fall

    def target_ok(self, insn: Insn, target: int) -> bool:
        if not self.sec.contains(target):
            self.report.add("branch-outside-entry",
                            f"{insn.mnemonic} leaves {self.sec.name} for {target:#x} before validation",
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
        if insn.target is not None or insn.mnemonic in ("nop", "nopw", "nopl"):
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
            is_store = pos == len(insn.operands) - 1 and len(insn.operands) == 2 and \
                insn.mnemonic in ("mov", "movb", "movw", "movl", "movq")
            self.check_rip_target(insn, target, 1 if insn.mnemonic == "lea" else 8, is_store, root)

    def check_rip_target(self, insn: Insn, target: int, width: int, is_store: bool, root: bool) -> None:
        ctx = self.ctx
        gate = ctx.gate_range
        if gate and gate[0] <= target < gate[1]:
            nxt = self.index.get(insn.end)
            ok = (is_store and root and nxt is not None
                  and classify(self.insns[nxt]) == "jmp" and self.insns[nxt].target == self.handoff)
            if not ok:
                self.report.add("gate-write-misplaced",
                                "the gate symbol may only be stored immediately before the "
                                f"{self.opts.handoff_symbol} jmp in {self.opts.entry_symbol}", insn.addr)
            return
        seg_lo = ctx.elf.load_at(target)
        seg_hi = ctx.elf.load_at(target + width - 1)
        if seg_lo is None or seg_hi is None:
            self.report.add("rip-unmapped", f"RIP-relative target {target:#x} is outside every PT_LOAD", insn.addr)
            return
        if (seg_lo.flags | seg_hi.flags) & PF_W:
            self.report.add("writable-access",
                            f"RIP-relative access to writable data {target:#x} before validation", insn.addr)
        if not seg_lo.flags & PF_R:
            self.report.add("rip-unreadable", f"RIP-relative target {target:#x} is not PF_R", insn.addr)
        if _overlaps_reloc(ctx.relocated, target, width):
            self.report.add("relocated-access",
                            f"RIP-relative access to relocated slot near {target:#x} before relocation",
                            insn.addr)
        hit = _protected_hit(ctx.protected, target, width)
        if hit:
            self.report.add("protected-access", f"RIP-relative access into {hit} before validation", insn.addr)

    # -- syscalls ----------------------------------------------------------
    def check_syscall(self, i: int, func: int) -> List[Tuple[int, int]]:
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
            return [(func, insn.end)]
        status = block_constant(self.insns, i, RDI, self.leaders)
        if status != REFUSAL_STATUS:
            shown = "non-immediate" if status is None else str(status)
            self.report.add("exit-status", f"exit_group status is {shown}; entry refusal must be exactly 3",
                            insn.addr)
        nxt = self.index.get(insn.end)
        if nxt is None or self.insns[nxt].mnemonic != "ud2" or self.insns[nxt].prefixes:
            self.report.add("exit-without-ud2", "exit_group is not immediately followed by ud2", insn.addr)
        else:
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
# Reserved-path (gated symbol) audit
# --------------------------------------------------------------------------
class GatedAudit:
    """No direct edge to a gated function except from its approved role gate."""

    def __init__(self, ctx: Context, opts: Options, report: Report):
        self.ctx = ctx
        self.opts = opts
        self.report = report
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
        for target, callers in opts.role_gate_callers.items():
            if target not in opts.gated_symbols:
                report.add("gate-caller-unknown-target", f"--role-gate-caller names ungated {target!r}")
            for caller in callers:
                if not [s for s in _symbols_named(elf, caller) if s.type == STT_FUNC and s.size]:
                    report.add("gate-caller-missing", f"role gate caller {caller!r} is not a sized STT_FUNC")
        self.edges: List[dict] = []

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

    def feed(self, insn: Insn) -> None:
        targets: List[int] = []
        if insn.target is not None:
            targets.append(insn.target)
        elif insn.comment_target is not None or any("(%rip)" in op for op in insn.operands):
            for op in insn.operands:
                try:
                    mem = mem_operand(op)
                except AuditError:
                    continue
                if mem is not None and mem.base == "%rip":
                    targets.append((insn.end + mem.disp) & 0xFFFFFFFFFFFFFFFF)
        for target in targets:
            name = self.gated_hit(target)
            if name is None:
                continue
            lo, hi = self.gated[name]
            if lo <= insn.addr < hi:
                continue  # internal edge
            owners = self.containing(insn.addr)
            approved = self.opts.role_gate_callers.get(name, set())
            labels = sorted(n for o in owners for n in self.names.get(o, ()))
            edge = {"from": hex(insn.addr), "callers": labels, "to": name, "insn": insn.mnemonic}
            self.edges.append(edge)
            if not owners:
                self.report.add("gated-edge-unattributed",
                                f"edge to gated {name!r} from code outside every sized function", insn.addr)
            elif not all(self.names.get(o, set()) & approved for o in owners):
                self.report.add("gated-edge",
                                f"unapproved {insn.mnemonic} edge from {'/'.join(labels)} to gated {name!r}",
                                insn.addr)

    def finish(self) -> None:
        for r in self.ctx.relocs:
            value = r.addend
            if value is None:
                continue
            name = self.gated_hit(value)
            if name:
                self.report.add("gated-address-in-data",
                                f"relocated data slot holds the address of gated {name!r}", r.offset)
        self.report.facts["gated_edges"] = self.edges


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------
def required_sections(ctx: Context, opts: Options) -> List[Section]:
    if opts.gated_symbols:
        return [s for s in ctx.elf.sections
                if s.flags & SHF_ALLOC and s.flags & SHF_EXECINSTR and s.size and s.type != SHT_NOBITS]
    return [ctx.entry_section] if ctx.entry_section else []


def audit(data: bytes, listing: Optional[Iterable[str]], opts: Options) -> Report:
    """Audit ``data`` (ELF bytes) with its objdump ``listing``. Raises AuditError."""
    report = Report()
    elf = parse_elf(data)
    ctx = check_elf(elf, opts, report)
    report.facts["e_entry"] = hex(elf.e_entry)
    walkable = (ctx.entry_section is not None and ctx.handoff_addr is not None
                and ctx.entry_addr is not None and elf.symbols is not None)
    if not walkable and not opts.gated_symbols:
        return report
    if listing is None:
        raise AuditError("disassembler-unavailable", "a disassembly listing is required for the code walk")
    needed = {s.name: s for s in required_sections(ctx, opts)}
    coverage: Dict[str, SectionCoverage] = {}
    seen: Set[str] = set()
    entry_insns: List[Insn] = []
    gated = GatedAudit(ctx, opts, report) if opts.gated_symbols else None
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
            gated.feed(insn)
    for name in needed:
        if name not in coverage:
            raise AuditError("listing-section-missing", f"listing does not contain section {name}")
        coverage[name].finish()
    if walkable:
        EntryWalk(ctx, opts, entry_insns, report).run()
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


def parse_gate_callers(values: Sequence[str]) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {}
    for value in values:
        target, sep, caller = value.partition("=")
        if not sep or not target or not caller:
            raise AuditError("bad-arguments", f"--role-gate-caller expects TARGET=CALLER, got {value!r}")
        out.setdefault(target, set()).add(caller)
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
                   help="one writable object the entry may store immediately before the handoff jmp")
    p.add_argument("--gated-symbol", action="append", default=[], metavar="SYM",
                   help="reserved function reachable only through its role gate (repeatable)")
    p.add_argument("--role-gate-caller", action="append", default=[], metavar="TARGET=CALLER",
                   help="approve CALLER's direct edges to gated TARGET (repeatable)")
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
                       parse_gate_callers(args.role_gate_caller))
        if not opts.entry_section:
            raise AuditError("bad-arguments", "--entry-section must name a section")
        with open(args.binary, "rb") as fh:
            data = fh.read()
        if args.disassembly is not None:
            with open(args.disassembly, encoding="utf-8") as fh:
                listing: Optional[List[str]] = fh.read().splitlines()
        else:
            objdump = args.objdump or shutil.which("objdump")
            if not objdump:
                raise AuditError("disassembler-unavailable", "GNU objdump not found; pass --objdump or --disassembly")
            sections = [] if opts.gated_symbols else [opts.entry_section]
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
