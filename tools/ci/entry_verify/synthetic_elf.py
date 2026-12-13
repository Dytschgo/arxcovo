"""Synthetic x86_64 ELF64 images and matching objdump listings for offline tests.

The tiny assembler below knows the exact encodings of the few instructions the
tests use, so every synthetic image carries real machine code and a listing
that matches it byte for byte, in the format of
``objdump -d -z -w --insn-width=16``. Nothing here runs a compiler.
"""
from __future__ import annotations

import dataclasses
import struct
from typing import Callable, Dict, List, Optional, Tuple

import verify_entry as ve

Encoder = Callable[[int, Dict[str, int]], Tuple[bytes, str]]


def _rel32(target: int, end: int) -> bytes:
    return struct.pack("<i", target - end)


def _disp(d: int) -> str:
    return f"-{-d:#x}" if d < 0 else f"{d:#x}"


class Asm:
    """Fixed-size instruction encoder with labels (rel32 branches only)."""

    def __init__(self, first_section: Optional[str] = None) -> None:
        self.items: List[tuple] = []
        self.first_section = first_section

    # structure ------------------------------------------------------------
    def func(self, name: str) -> "Asm":
        self.items.append(("func", name))
        return self

    def section(self, name: str, gap: int = 0, fill: int = 0x90) -> "Asm":
        """End the current section here, emit ``gap`` raw ``fill`` bytes outside every
        section (and outside the listing), then start section ``name``."""
        self.items.append(("section", name, gap, fill))
        return self

    def extend(self, other: "Asm") -> "Asm":
        self.items += other.items
        return self

    def label(self, name: str) -> "Asm":
        self.items.append(("label", name))
        return self

    def _insn(self, size: int, enc: Encoder) -> "Asm":
        self.items.append(("insn", size, enc))
        return self

    def _fixed(self, raw: bytes, text: str) -> "Asm":
        return self._insn(len(raw), lambda addr, syms: (raw, text))

    # instructions ---------------------------------------------------------
    def mov_eax(self, imm: int) -> "Asm":
        return self._fixed(b"\xb8" + struct.pack("<I", imm), f"mov    ${imm:#x},%eax")

    def mov_edi(self, imm: int) -> "Asm":
        return self._fixed(b"\xbf" + struct.pack("<I", imm), f"mov    ${imm:#x},%edi")

    def mov_rax_from_rdi(self) -> "Asm":
        return self._fixed(b"\x48\x89\xf8", "mov    %rdi,%rax")

    def mov_edi_from_eax(self) -> "Asm":
        return self._fixed(b"\x89\xc7", "mov    %eax,%edi")

    def xor_eax(self) -> "Asm":
        return self._fixed(b"\x31\xc0", "xor    %eax,%eax")

    def test_eax(self) -> "Asm":
        return self._fixed(b"\x85\xc0", "test   %eax,%eax")

    def add_eax(self, imm8: int) -> "Asm":
        return self._fixed(b"\x83\xc0" + bytes([imm8]), f"add    ${imm8:#x},%eax")

    def syscall(self) -> "Asm":
        return self._fixed(b"\x0f\x05", "syscall")

    def sysenter(self) -> "Asm":
        return self._fixed(b"\x0f\x34", "sysenter")

    def int80(self) -> "Asm":
        return self._fixed(b"\xcd\x80", "int    $0x80")

    def ud2(self) -> "Asm":
        return self._fixed(b"\x0f\x0b", "ud2")

    def ret(self) -> "Asm":
        return self._fixed(b"\xc3", "ret")

    def nop(self) -> "Asm":
        return self._fixed(b"\x90", "nop")

    def hlt(self) -> "Asm":
        return self._fixed(b"\xf4", "hlt")

    def call_rax(self) -> "Asm":
        return self._fixed(b"\xff\xd0", "call   *%rax")

    def jmp_rax(self) -> "Asm":
        return self._fixed(b"\xff\xe0", "jmp    *%rax")

    def fs_canary(self) -> "Asm":
        return self._fixed(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00", "mov    %fs:0x28,%rax")

    def abs_load(self, addr: int) -> "Asm":
        return self._fixed(b"\x8b\x04\x25" + struct.pack("<I", addr), f"mov    {addr:#x},%eax")

    def cmp_rax(self, imm8: int) -> "Asm":
        return self._fixed(b"\x48\x83\xf8" + bytes([imm8]), f"cmp    ${imm8:#x},%rax")

    def cmp_al(self, imm8: int) -> "Asm":
        return self._fixed(b"\x3c" + bytes([imm8]), f"cmp    ${imm8:#x},%al")

    def cmp_eax(self, imm8: int) -> "Asm":
        return self._fixed(b"\x83\xf8" + bytes([imm8]), f"cmp    ${imm8:#x},%eax")

    def cmp_ax(self, imm8: int) -> "Asm":
        return self._fixed(b"\x66\x83\xf8" + bytes([imm8]), f"cmp    ${imm8:#x},%ax")

    def cpuid(self) -> "Asm":
        return self._fixed(b"\x0f\xa2", "cpuid")

    def rdtsc(self) -> "Asm":
        return self._fixed(b"\x0f\x31", "rdtsc")

    def rdmsr(self) -> "Asm":
        return self._fixed(b"\x0f\x32", "rdmsr")

    def _branch(self, opcode: bytes, mnemonic: str, label: str, delta: int = 0) -> "Asm":
        size = len(opcode) + 4

        def enc(addr: int, syms: Dict[str, int]) -> Tuple[bytes, str]:
            target = syms[label] + delta
            return opcode + _rel32(target, addr + size), f"{mnemonic:<6} {target:x} <{label}>"

        return self._insn(size, enc)

    def jmp(self, label: str, delta: int = 0) -> "Asm":
        return self._branch(b"\xe9", "jmp", label, delta)

    def call(self, label: str) -> "Asm":
        return self._branch(b"\xe8", "call", label)

    def je(self, label: str) -> "Asm":
        return self._branch(b"\x0f\x84", "je", label)

    def jne(self, label: str) -> "Asm":
        return self._branch(b"\x0f\x85", "jne", label)

    def _rip(self, opcode: bytes, label: str, fmt: str, tail: bytes = b"", delta: int = 0) -> "Asm":
        size = len(opcode) + 4 + len(tail)

        def enc(addr: int, syms: Dict[str, int]) -> Tuple[bytes, str]:
            target = syms[label] + delta
            d = target - (addr + size)
            shown = label if delta == 0 else f"{label}{delta:+#x}"
            text = fmt.format(rip=f"{_disp(d)}(%rip)") + f"        # {target:x} <{shown}>"
            return opcode + struct.pack("<i", d) + tail, text

        return self._insn(size, enc)

    def load_rip(self, label: str, delta: int = 0) -> "Asm":
        return self._rip(b"\x48\x8b\x05", label, "mov    {rip},%rax", delta=delta)

    def load_rip_eax(self, label: str, delta: int = 0) -> "Asm":
        return self._rip(b"\x8b\x05", label, "mov    {rip},%eax", delta=delta)

    def movdqu_rip(self, label: str, delta: int = 0) -> "Asm":
        return self._rip(b"\xf3\x0f\x6f\x05", label, "movdqu {rip},%xmm0", delta=delta)

    def lea_rip(self, label: str) -> "Asm":
        return self._rip(b"\x48\x8d\x05", label, "lea    {rip},%rax")

    def store_rip_byte(self, label: str, imm: int = 1) -> "Asm":
        return self._rip(b"\xc6\x05", label, f"movb   ${imm:#x},{{rip}}", bytes([imm]))

    def store_rip_rax(self, label: str) -> "Asm":
        return self._rip(b"\x48\x89\x05", label, "mov    %rax,{rip}")

    def movq_rip_imm(self, label: str, imm: int, delta: int = 0) -> "Asm":
        return self._rip(b"\x48\xc7\x05", label, f"movq   ${imm:#x},{{rip}}", struct.pack("<I", imm), delta)

    def movl_rip_imm(self, label: str, imm: int, delta: int = 0) -> "Asm":
        return self._rip(b"\xc7\x05", label, f"movl   ${imm:#x},{{rip}}", struct.pack("<I", imm), delta)

    def cmpq_rip(self, label: str, imm8: int) -> "Asm":
        return self._rip(b"\x48\x83\x3d", label, f"cmpq   ${imm8:#x},{{rip}}", bytes([imm8]))

    # assembly -------------------------------------------------------------
    def layout(self, base: int, first: str) -> Tuple[Dict[str, int], Dict[str, Tuple[int, int]], int,
                                                     List[Tuple[str, int, int]]]:
        """``(labels, sized functions, total size, [(section, start, end)])``."""
        labels: Dict[str, int] = {}
        funcs: List[Tuple[str, int]] = []
        sections: List[Tuple[str, int, int]] = []
        cur, cur_start = first, base
        addr = base
        for item in self.items:
            if item[0] in ("func", "label"):
                labels[item[1]] = addr
                if item[0] == "func":
                    funcs.append((item[1], addr))
            elif item[0] == "section":
                sections.append((cur, cur_start, addr))
                addr += item[2]
                cur, cur_start = item[1], addr
            else:
                addr += item[1]
        sections.append((cur, cur_start, addr))
        sized = {}
        for i, (name, start) in enumerate(funcs):
            end = funcs[i + 1][1] if i + 1 < len(funcs) else addr
            end = min([end] + [e for _n, s, e in sections if s <= start < e])  # stop at the section end
            sized[name] = (start, end - start)
        return labels, sized, addr - base, sections

    def emit(self, base: int, syms: Dict[str, int]) -> Tuple[bytes, List[List[str]]]:
        """``(image bytes including raw gaps, listing lines per section)``."""
        out = bytearray()
        lines: List[List[str]] = [[]]
        addr = base
        for item in self.items:
            if item[0] == "func":
                lines[-1].append(f"{addr:016x} <{item[1]}>:")
                continue
            if item[0] == "label":
                continue
            if item[0] == "section":
                out += bytes([item[3]]) * item[2]
                addr += item[2]
                lines.append([])
                continue
            raw, text = item[2](addr, syms)
            assert len(raw) == item[1], (text, len(raw), item[1])
            hexbytes = " ".join(f"{b:02x}" for b in raw)
            lines[-1].append(f"{addr:8x}:\t{hexbytes:<47} \t{text}")
            out += raw
            addr += len(raw)
        return bytes(out), lines


@dataclasses.dataclass
class Spec:
    entry: Asm
    text: Asm
    entry_section: str = ".text.arx_entry"
    entry_writable: bool = False
    e_entry: object = "_arx_entry"
    e_type: int = ve.ET_DYN
    interp: bool = False
    needed: bool = False
    bind_now: Optional[str] = "flags"          # flags | flags_1 | dt | None
    pie_flag: bool = True
    relro: bool = True
    gnu_stack: Optional[str] = "nx"           # nx | x | None
    wx_segment: bool = False
    slot_target: Optional[str] = "_start"     # R_X86_64_RELATIVE slot in .data.rel.ro
    extra_relocs: List[Tuple[str, int, Optional[str]]] = dataclasses.field(default_factory=list)
    ctor: Optional[str] = None                # .init_array entry
    jmprel: bool = False
    extra_dyn: List[Tuple[int, int]] = dataclasses.field(default_factory=list)
    symtab: bool = True
    dynamic: bool = True
    relr_target: Optional[str] = None         # DT_RELR slot (relr_slot) holding this address in place
    rel_target: Optional[str] = None          # DT_REL slot (rel_slot) holding this address in place
    stale_rela: Optional[Tuple[str, str]] = None  # section-only SHT_RELA entry (slot, value)
    dyn_patch: Dict[int, Optional[int]] = dataclasses.field(default_factory=dict)  # None drops the tag
    text_seg_flags: Optional[int] = None      # put .text in its own PT_LOAD with these flags
    decoy_entry: bool = False                 # entry sh_offset points at an unmapped copy
    # (flags, vaddr, size) PT_LOADs that replace the read-only [0, 0x1000) one; offset == vaddr.
    r_loads: Optional[List[Tuple[int, int, int]]] = None
    # (flags, offset, vaddr, filesz, memsz) PT_LOADs appended after the default ones.
    extra_loads: List[Tuple[int, int, int, int, int]] = dataclasses.field(default_factory=list)
    omit_sections: Tuple[str, ...] = ()       # section headers left out of the image


R_BASE, ENTRY_BASE, TEXT_BASE, RW_BASE = 0x0, 0x1000, 0x1800, 0x2000
INTERP_ADDR, DYNSTR_ADDR, RELA_ADDR, RELAPLT_ADDR, RODATA_ADDR = 0x300, 0x380, 0x400, 0x700, 0x800
STALE_ADDR, RELR_ADDR, REL_ADDR = 0x680, 0x6c0, 0x6e0
SLOT_ADDR, INIT_ARRAY_ADDR, DYNAMIC_ADDR, GOT_ADDR, DATA_ADDR = 0x2000, 0x2100, 0x2200, 0x2400, 0x2800
NONALLOC_BASE = 0x3000

DATA_SYMBOLS = {
    "arx_const": (RODATA_ADDR, 8),
    "slot": (SLOT_ADDR, 8),
    "relr_slot": (SLOT_ADDR + 8, 8),
    "rel_slot": (SLOT_ADDR + 16, 8),
    "got_entry": (GOT_ADDR, 8),
    "arx_entry_gate": (DATA_ADDR, 8),
    "mutable": (DATA_ADDR + 8, 8),
    "small_gate": (DATA_ADDR + 16, 4),
    "dirty_gate": (DATA_ADDR + 24, 8),        # initial value 1
    "init_slot": (INIT_ARRAY_ADDR, 8),
}


def _data_section(addr: int) -> str:
    for name, lo, size in ((".rodata", RODATA_ADDR, 8), (".data.rel.ro", SLOT_ADDR, 24),
                           (".got", GOT_ADDR, 8), (".init_array", INIT_ARRAY_ADDR, 8)):
        if lo <= addr < lo + size:
            return name
    return ".data"


def build(spec: Spec) -> Tuple[bytes, List[str]]:
    """Return ``(elf_bytes, listing_lines)`` for ``spec``."""
    e_labels, e_funcs, e_size, e_secs = spec.entry.layout(ENTRY_BASE, spec.entry.first_section
                                                          or spec.entry_section)
    t_labels, t_funcs, t_size, t_secs = spec.text.layout(TEXT_BASE, spec.text.first_section or ".text")
    assert e_size <= TEXT_BASE - ENTRY_BASE and t_size <= RW_BASE - TEXT_BASE
    assert not spec.decoy_entry or len(e_secs) == 1
    syms: Dict[str, int] = {name: addr for name, (addr, _s) in DATA_SYMBOLS.items()}
    syms.update(e_labels)
    syms.update(t_labels)
    entry_code, entry_lines = spec.entry.emit(ENTRY_BASE, syms)
    text_code, text_lines = spec.text.emit(TEXT_BASE, syms)

    image = bytearray(NONALLOC_BASE)
    image[RODATA_ADDR:RODATA_ADDR + 8] = struct.pack("<Q", 0x41)
    image[DATA_ADDR + 24] = 1  # dirty_gate
    image[ENTRY_BASE:ENTRY_BASE + len(entry_code)] = (b"\xf4" * len(entry_code) if spec.decoy_entry
                                                      else entry_code)
    image[TEXT_BASE:TEXT_BASE + len(text_code)] = text_code
    if spec.interp:
        image[INTERP_ADDR:INTERP_ADDR + 28] = b"/lib64/ld-linux-x86-64.so.2\0"
    dynstr = b"\0libc.so.6\0"
    image[DYNSTR_ADDR:DYNSTR_ADDR + len(dynstr)] = dynstr

    relocs: List[Tuple[int, int, int]] = []
    if spec.slot_target:
        relocs.append((SLOT_ADDR, ve.R_X86_64_RELATIVE, syms[spec.slot_target]))
    if spec.ctor:
        relocs.append((INIT_ARRAY_ADDR, ve.R_X86_64_RELATIVE, syms[spec.ctor]))
    for where, rtype, addend in spec.extra_relocs:
        relocs.append((syms[where], rtype, syms[addend] if addend else 0))
    rela = b"".join(struct.pack("<QQq", off, rtype, add) for off, rtype, add in relocs)
    assert len(rela) <= STALE_ADDR - RELA_ADDR
    image[RELA_ADDR:RELA_ADDR + len(rela)] = rela
    stale = b""
    if spec.stale_rela:
        where, value = spec.stale_rela
        stale = struct.pack("<QQq", syms[where], ve.R_X86_64_RELATIVE, syms[value])
        image[STALE_ADDR:STALE_ADDR + len(stale)] = stale
    relr = b""
    if spec.relr_target:
        relr = struct.pack("<Q", syms["relr_slot"])
        image[RELR_ADDR:RELR_ADDR + 8] = relr
        struct.pack_into("<Q", image, syms["relr_slot"], syms[spec.relr_target])
    rel = b""
    if spec.rel_target:
        rel = struct.pack("<QQ", syms["rel_slot"], ve.R_X86_64_RELATIVE)
        image[REL_ADDR:REL_ADDR + 16] = rel
        struct.pack_into("<Q", image, syms["rel_slot"], syms[spec.rel_target])
    relaplt = struct.pack("<QQq", GOT_ADDR, 7, 0) if spec.jmprel else b""  # R_X86_64_JUMP_SLOT
    image[RELAPLT_ADDR:RELAPLT_ADDR + len(relaplt)] = relaplt

    dyn: List[Tuple[int, int]] = []
    if spec.needed:
        dyn.append((ve.DT_NEEDED, 1))
    dyn += [(ve.DT_STRTAB, DYNSTR_ADDR), (10, len(dynstr))]
    if rela:
        dyn += [(ve.DT_RELA, RELA_ADDR), (ve.DT_RELASZ, len(rela)), (ve.DT_RELAENT, 24)]
    if relr:
        dyn += [(ve.DT_RELR, RELR_ADDR), (ve.DT_RELRSZ, len(relr)), (ve.DT_RELRENT, 8)]
    if rel:
        dyn += [(ve.DT_REL, REL_ADDR), (ve.DT_RELSZ, len(rel)), (ve.DT_RELENT, 16)]
    if spec.jmprel:
        dyn += [(ve.DT_JMPREL, RELAPLT_ADDR), (ve.DT_PLTRELSZ, len(relaplt)), (20, ve.DT_RELA)]
    if spec.ctor:
        dyn += [(ve.DT_INIT_ARRAY, INIT_ARRAY_ADDR), (ve.DT_INIT_ARRAYSZ, 8)]
    flags_1 = ve.DF_1_PIE if spec.pie_flag else 0
    if spec.bind_now == "flags":
        dyn.append((ve.DT_FLAGS, ve.DF_BIND_NOW))
    elif spec.bind_now == "flags_1":
        flags_1 |= ve.DF_1_NOW
    elif spec.bind_now == "dt":
        dyn.append((ve.DT_BIND_NOW, 0))
    if flags_1:
        dyn.append((ve.DT_FLAGS_1, flags_1))
    dyn += spec.extra_dyn
    for tag, value in spec.dyn_patch.items():
        dyn = [(t, v) for t, v in dyn if t != tag]
        if value is not None:
            dyn.append((tag, value))
    dyn.append((ve.DT_NULL, 0))
    dynamic = b"".join(struct.pack("<QQ", t & 0xFFFFFFFFFFFFFFFF, v) for t, v in dyn)
    assert len(dynamic) <= GOT_ADDR - DYNAMIC_ADDR
    if spec.dynamic:
        image[DYNAMIC_ADDR:DYNAMIC_ADDR + len(dynamic)] = dynamic

    # Program headers.
    phdrs: List[Tuple[int, int, int, int, int, int]] = []  # type, flags, off, vaddr, filesz, memsz
    if spec.interp:
        phdrs.append((ve.PT_INTERP, ve.PF_R, INTERP_ADDR, INTERP_ADDR, 28, 28))
    for flags, vaddr, size in spec.r_loads or [(ve.PF_R, R_BASE, 0x1000)]:
        phdrs.append((ve.PT_LOAD, flags, vaddr, vaddr, size, size))
    rx = ve.PF_R | ve.PF_X | (ve.PF_W if spec.wx_segment else 0)
    if spec.text_seg_flags is None:
        phdrs.append((ve.PT_LOAD, rx, ENTRY_BASE, ENTRY_BASE, 0x1000, 0x1000))
    else:
        phdrs.append((ve.PT_LOAD, rx, ENTRY_BASE, ENTRY_BASE, 0x800, 0x800))
        phdrs.append((ve.PT_LOAD, spec.text_seg_flags, TEXT_BASE, TEXT_BASE, 0x800, 0x800))
    phdrs.append((ve.PT_LOAD, ve.PF_R | ve.PF_W, RW_BASE, RW_BASE, 0x1000, 0x1000))
    for flags, off, vaddr, filesz, memsz in spec.extra_loads:
        phdrs.append((ve.PT_LOAD, flags, off, vaddr, filesz, memsz))
    if spec.dynamic:
        phdrs.append((ve.PT_DYNAMIC, ve.PF_R | ve.PF_W, DYNAMIC_ADDR, DYNAMIC_ADDR, len(dynamic),
                      len(dynamic)))
    if spec.relro:
        phdrs.append((ve.PT_GNU_RELRO, ve.PF_R, RW_BASE, RW_BASE, 0x800, 0x800))
    if spec.gnu_stack:
        flags = ve.PF_R | ve.PF_W | (ve.PF_X if spec.gnu_stack == "x" else 0)
        phdrs.append((ve.PT_GNU_STACK, flags, 0, 0, 0, 0))
    phoff = 64
    for i, (ptype, pflags, off, vaddr, filesz, memsz) in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", image, phoff + i * 56, ptype, pflags, off, vaddr, vaddr,
                         filesz, memsz, 0x1000 if ptype == ve.PT_LOAD else 8)

    # Sections.
    shstr = bytearray(b"\0")

    def name_off(name: str) -> int:
        off = len(shstr)
        shstr.extend(name.encode() + b"\0")
        return off

    AX = ve.SHF_ALLOC | ve.SHF_EXECINSTR
    WA = ve.SHF_ALLOC | ve.SHF_WRITE
    entry_flags = AX | (ve.SHF_WRITE if spec.entry_writable else 0)
    sections: List[tuple] = [(0, 0, 0, 0, 0, 0, 0, 0)]  # name, type, flags, addr, off, size, link, entsize
    index: Dict[str, int] = {}

    def add(name: str, stype: int, flags: int, addr: int, off: int, size: int, link: int = 0,
            entsize: int = 0) -> None:
        if name in spec.omit_sections:
            return
        index[name] = len(sections)
        sections.append((name_off(name), stype, flags, addr, off, size, link, entsize))

    if spec.interp:
        add(".interp", ve.SHT_PROGBITS, ve.SHF_ALLOC, INTERP_ADDR, INTERP_ADDR, 28)
    add(".dynstr", ve.SHT_STRTAB, ve.SHF_ALLOC, DYNSTR_ADDR, DYNSTR_ADDR, len(dynstr))
    if rela:
        add(".rela.dyn", ve.SHT_RELA, ve.SHF_ALLOC, RELA_ADDR, RELA_ADDR, len(rela), 0, 24)
    if relaplt:
        add(".rela.plt", ve.SHT_RELA, ve.SHF_ALLOC, RELAPLT_ADDR, RELAPLT_ADDR, len(relaplt), 0, 24)
    if stale:
        add(".rela.stale", ve.SHT_RELA, ve.SHF_ALLOC, STALE_ADDR, STALE_ADDR, len(stale), 0, 24)
    if relr:
        add(".relr.dyn", ve.SHT_RELR, ve.SHF_ALLOC, RELR_ADDR, RELR_ADDR, len(relr), 0, 8)
    if rel:
        add(".rel.dyn", ve.SHT_REL, ve.SHF_ALLOC, REL_ADDR, REL_ADDR, len(rel), 0, 16)
    add(".rodata", ve.SHT_PROGBITS, ve.SHF_ALLOC, RODATA_ADDR, RODATA_ADDR, 8)
    tail = bytearray()
    entry_off = ENTRY_BASE
    if spec.decoy_entry:
        entry_off = NONALLOC_BASE
        tail += entry_code
        while len(tail) % 8:
            tail.append(0)
    code_secs: List[Tuple[int, int, str]] = []  # (start, end, name) of every emitted code section
    for name, start, end in e_secs + t_secs:
        if end > start:
            is_entry = name == spec.entry_section
            add(name, ve.SHT_PROGBITS, entry_flags if is_entry else AX, start,
                entry_off if is_entry and spec.decoy_entry else start, end - start)
            code_secs.append((start, end, name))

    def code_shndx(addr: int) -> int:
        return next(index[n] for s, e, n in code_secs if s <= addr < e)
    add(".data.rel.ro", ve.SHT_PROGBITS, WA, SLOT_ADDR, SLOT_ADDR, 24)
    if spec.ctor:
        add(".init_array", 14, WA, INIT_ARRAY_ADDR, INIT_ARRAY_ADDR, 8)
    if spec.dynamic:
        add(".dynamic", 6, WA, DYNAMIC_ADDR, DYNAMIC_ADDR, len(dynamic), index[".dynstr"], 16)
    add(".got", ve.SHT_PROGBITS, WA, GOT_ADDR, GOT_ADDR, 8)
    add(".data", ve.SHT_PROGBITS, WA, DATA_ADDR, DATA_ADDR, 32)

    if spec.symtab:
        strtab = bytearray(b"\0")
        symtab = bytearray(24)  # null symbol

        def sym(name: str, value: int, size: int, stype: int, shndx: int) -> None:
            off = len(strtab)
            strtab.extend(name.encode() + b"\0")
            symtab.extend(struct.pack("<IBBHQQ", off, (1 << 4) | stype, 0, shndx, value, size))

        for name, (addr, size) in {**e_funcs, **t_funcs}.items():
            sym(name, addr, size, ve.STT_FUNC, code_shndx(addr))
        for name, (addr, size) in DATA_SYMBOLS.items():
            sec = _data_section(addr)
            if sec in index:
                sym(name, addr, size, ve.STT_OBJECT, index[sec])
        symtab_off = NONALLOC_BASE + len(tail)
        tail += symtab
        strtab_off = NONALLOC_BASE + len(tail)
        tail += strtab
        add(".strtab", ve.SHT_STRTAB, 0, 0, strtab_off, len(strtab))
        add(".symtab", ve.SHT_SYMTAB, 0, 0, symtab_off, len(symtab), index[".strtab"], 24)
    shstrndx = len(sections)
    shstr_name = name_off(".shstrtab")
    shstr_off = NONALLOC_BASE + len(tail)
    tail += shstr
    sections.append((shstr_name, ve.SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0))
    while len(tail) % 8:
        tail.append(0)
    shoff = NONALLOC_BASE + len(tail)
    for s in sections:
        tail += struct.pack("<IIQQQQIIQQ", s[0], s[1], s[2], s[3], s[4], s[5], s[6], 0, 1, s[7])
    image += tail

    e_entry = spec.e_entry if isinstance(spec.e_entry, int) else syms[spec.e_entry]
    image[0:16] = b"\x7fELF" + bytes([ve.ELFCLASS64, ve.ELFDATA2LSB, 1, 0]) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, spec.e_type, ve.EM_X86_64, 1, e_entry, phoff,
                     shoff, 0, 64, 56, len(phdrs), 64, len(sections), shstrndx)

    listing = ["", "fixture:     file format elf64-x86-64", ""]
    for (name, start, end), lines in zip(e_secs + t_secs, entry_lines + text_lines):
        if end > start:
            listing += ["", f"Disassembly of section {name}:", ""] + lines
    return bytes(image), listing


def start_text() -> Asm:
    """A ``.text`` holding ``_start`` (exit 0) and ordinary application functions."""
    return (Asm().func("_start").mov_edi(0).mov_eax(231).syscall().hlt()
            .func("app_main").xor_eax().ret()
            .func("app_entry").xor_eax().ret())


def good_entry() -> Asm:
    """The canonical passing entry: bounded immediate syscalls, refusal, handoff."""
    return (Asm().func("_arx_entry")
            .mov_eax(102).syscall()            # getuid
            .test_eax().jne(".Lrefuse")
            .mov_eax(39).syscall()             # getpid
            .call("arx_check")
            .test_eax().jne(".Lrefuse")
            .jmp("_start")
            .label(".Lrefuse")
            .mov_edi(3).mov_eax(231).syscall().ud2()
            .func("arx_check")
            .lea_rip("arx_const")
            .load_rip("arx_const")
            .add_eax(1)
            .ret())
