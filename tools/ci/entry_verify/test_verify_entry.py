"""Offline, cross-platform tests for verify_entry (no compiler, objdump or network).

Every image here is a synthetic ELF64 file with real x86_64 machine code and a
byte-identical objdump-format listing (see ``synthetic_elf.py``).
"""
import contextlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import synthetic_elf as se
import verify_entry as ve
from synthetic_elf import Asm, Spec


def run(spec: Spec, **opts) -> ve.Report:
    data, listing = se.build(spec)
    return ve.audit(data, listing, ve.Options(**opts))


def spec(entry: Asm = None, text: Asm = None, **kw) -> Spec:
    return Spec(entry if entry is not None else se.good_entry(),
                text if text is not None else se.start_text(), **kw)


def refuse(asm: Asm, label: str = ".Lrefuse") -> Asm:
    return asm.label(label).mov_edi(3).mov_eax(231).syscall().ud2()


class Base(unittest.TestCase):
    def assertPass(self, report: ve.Report) -> None:
        self.assertTrue(report.ok, [v.human() for v in report.violations])

    def assertCodes(self, report: ve.Report, *codes: str) -> None:
        self.assertFalse(report.ok)
        missing = set(codes) - report.codes()
        self.assertFalse(missing, f"missing {missing}; got {[v.human() for v in report.violations]}")

    def assertBadArguments(self, s: Spec, **opts) -> None:
        with self.assertRaises(ve.AuditError) as cm:
            run(s, **opts)
        self.assertEqual(cm.exception.code, "bad-arguments")


class PositiveFixture(Base):
    def test_canonical_entry_passes_with_facts(self):
        report = run(spec())
        self.assertPass(report)
        names = [s["name"] for s in report.facts["syscalls"]]
        self.assertEqual(sorted(set(names)), ["exit_group", "getpid", "getuid"])
        self.assertEqual(len(report.facts["handoff_edges"]), 1)
        self.assertEqual(len(report.facts["functions"]), 2)
        self.assertEqual(report.facts["relocations"], 1)

    def test_bind_now_variants_pass(self):
        for variant in ("flags", "flags_1", "dt"):
            with self.subTest(variant=variant):
                self.assertPass(run(spec(bind_now=variant)))

    def test_xor_zero_syscall_number_is_read(self):
        entry = Asm().func("_arx_entry").xor_eax().syscall().jmp("_start")
        report = run(spec(entry))
        self.assertPass(report)
        self.assertEqual(report.facts["syscalls"][0]["name"], "read")

    def test_return_site_of_noreturn_helper_is_not_walked(self):
        # The bytes after the call would be a root ret if they were reachable.
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lfail")
                 .jmp("_start").label(".Lfail").call("die").ret())
        entry = refuse(entry.func("die"), ".Ldie")
        self.assertPass(run(spec(entry)))
        # Control: once the helper can return, the same return site is a root ret.
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lfail")
                 .jmp("_start").label(".Lfail").call("helper").ret()
                 .func("helper").xor_eax().ret())
        self.assertCodes(run(spec(entry)), "root-ret")

    def test_syscall_allowlist_is_pinned(self):
        self.assertEqual(ve.SYSCALL_ALLOWLIST, {
            0: "read", 3: "close", 5: "fstat", 6: "lstat", 7: "poll", 39: "getpid", 41: "socket",
            42: "connect", 46: "sendmsg", 47: "recvmsg", 52: "getpeername", 55: "getsockopt",
            72: "fcntl", 102: "getuid", 107: "geteuid", 217: "getdents64", 228: "clock_gettime",
            231: "exit_group", 257: "openat", 262: "newfstatat", 271: "ppoll", 332: "statx",
            434: "pidfd_open"})


class ElfHeader(Base):
    def corrupt(self, offset: int, value: bytes) -> bytes:
        data = bytearray(se.build(spec())[0])
        data[offset:offset + len(value)] = value
        return bytes(data)

    def assertError(self, data: bytes, code: str) -> None:
        with self.assertRaises(ve.AuditError) as cm:
            ve.audit(data, [], ve.Options())
        self.assertEqual(cm.exception.code, code)

    def test_rejects_non_elf_and_wrong_class_data_machine(self):
        self.assertError(b"MZ" + bytes(100), "not-elf")
        self.assertError(self.corrupt(4, b"\x01"), "elf-class")
        self.assertError(self.corrupt(5, b"\x02"), "elf-data")
        self.assertError(self.corrupt(18, struct.pack("<H", 3)), "elf-machine")

    def test_rejects_truncated_file(self):
        data = se.build(spec())[0]
        self.assertError(data[:0x2800], "malformed-elf")

    def test_requires_et_dyn_and_nonzero_entry(self):
        self.assertCodes(run(spec(e_type=2)), "elf-type")
        self.assertCodes(run(spec(e_entry=0)), "entry-zero", "entry-mismatch")

    def test_requires_df_1_pie(self):
        self.assertCodes(run(spec(pie_flag=False)), "not-pie")

    def test_missing_dynamic_fails_closed_on_pie_relro_and_bind_now(self):
        # Before the fix this exact spec audited clean: every check sat behind PT_DYNAMIC.
        report = run(spec(dynamic=False, relro=False, pie_flag=False, bind_now=None))
        self.assertCodes(report, "missing-dynamic", "missing-relro", "not-pie", "missing-bind-now")
        self.assertCodes(run(spec(dynamic=False)), "missing-dynamic", "not-pie", "missing-bind-now")
        self.assertCodes(run(spec(relro=False)), "missing-relro")


class LoadMapping(Base):
    """The audited bytes and the handoff must be what the kernel maps executable."""

    def test_entry_section_offset_must_match_its_segment(self):
        # The section header points at a benign copy outside every PT_LOAD; the
        # kernel maps hlt bytes at sh_addr. The listing matches the copy.
        self.assertCodes(run(spec(decoy_entry=True)), "entry-section-mapping")

    def test_handoff_must_be_in_an_executable_read_only_segment(self):
        for flags in (ve.PF_R, ve.PF_R | ve.PF_W):
            with self.subTest(flags=flags):
                self.assertCodes(run(spec(text_seg_flags=flags)), "handoff-segment")
        self.assertPass(run(spec(text_seg_flags=ve.PF_R | ve.PF_X)))

    def test_writable_entry_segment_fails(self):
        self.assertCodes(run(spec(wx_segment=True)), "wx-segment", "entry-section-segment",
                         "handoff-segment")

    def test_whole_binary_audit_checks_every_code_section_mapping(self):
        self.assertCodes(run(spec(text_seg_flags=ve.PF_R), gated_symbols=("app_main",)), "section-mapping")


class Fixture3LoaderAndHardening(Base):
    """ADR 0101 negative fixture 3: PT_INTERP / DT_NEEDED, plus RELRO and stack."""

    def test_interp_and_needed_fail(self):
        self.assertCodes(run(spec(interp=True, needed=True)), "pt-interp", "dt-needed")
        self.assertCodes(run(spec(interp=True)), "pt-interp")
        self.assertCodes(run(spec(needed=True)), "dt-needed")

    def test_search_path_and_audit_tags_fail(self):
        for tag, code in ((ve.DT_RPATH, "dt-rpath"), (ve.DT_RUNPATH, "dt-runpath"),
                          (ve.DT_AUDIT, "dt-audit"), (ve.DT_DEPAUDIT, "dt-depaudit"),
                          (ve.DT_AUXILIARY, "dt-auxiliary"), (ve.DT_FILTER, "dt-filter"),
                          (ve.DT_TEXTREL, "dt-textrel"), (ve.DT_VERNEED, "dt-verneed")):
            with self.subTest(code=code):
                self.assertCodes(run(spec(extra_dyn=[(tag, 1)])), code)

    def test_df_textrel_fails(self):
        self.assertCodes(run(spec(extra_dyn=[(ve.DT_FLAGS, ve.DF_TEXTREL)])), "dt-textrel")

    def test_missing_relro_or_bind_now_fails(self):
        self.assertCodes(run(spec(relro=False)), "missing-relro")
        self.assertCodes(run(spec(bind_now=None)), "missing-bind-now")

    def test_stack_and_wx_segments_fail(self):
        self.assertCodes(run(spec(gnu_stack="x")), "exec-stack")
        self.assertCodes(run(spec(gnu_stack=None)), "missing-gnu-stack")
        self.assertCodes(run(spec(wx_segment=True)), "wx-segment")


class RelocationTables(Base):
    """Complete table metadata, both views agree, and RELR/REL are resolved."""

    def test_partial_or_inconsistent_metadata_fails(self):
        cases = {
            "no DT_RELAENT": dict(dyn_patch={ve.DT_RELAENT: None}),
            "DT_RELAENT 16": dict(dyn_patch={ve.DT_RELAENT: 16}),
            "DT_RELASZ not whole": dict(dyn_patch={ve.DT_RELASZ: 23}),
            "no DT_RELASZ": dict(dyn_patch={ve.DT_RELASZ: None}),
            "DT_RELR alone": dict(extra_dyn=[(ve.DT_RELR, se.RELR_ADDR)]),
            "DT_RELRSZ alone": dict(extra_dyn=[(ve.DT_RELRSZ, 8)]),
            "DT_RELRENT 16": dict(relr_target="_start", dyn_patch={ve.DT_RELRENT: 16}),
            "DT_RELENT missing": dict(rel_target="_start", dyn_patch={ve.DT_RELENT: None}),
        }
        for name, kw in cases.items():
            with self.subTest(name=name):
                self.assertCodes(run(spec(**kw)), "reloc-metadata")

    def test_relr_and_rel_are_parsed_and_pass_when_benign(self):
        report = run(spec(relr_target="_start", rel_target="app_main"))
        self.assertPass(report)
        self.assertEqual(report.facts["relocations"], 3)

    def test_duplicate_slot_in_one_view_fails(self):
        self.assertCodes(run(spec(extra_relocs=[("slot", ve.R_X86_64_RELATIVE, "_start")])),
                         "reloc-duplicate")

    def test_views_that_disagree_fail(self):
        self.assertCodes(run(spec(stale_rela=("slot", "app_main"))), "reloc-conflict")
        # The same entry seen through the dynamic table and its section header is fine.
        self.assertPass(run(spec()))

    def test_relr_decoding(self):
        blob = struct.pack("<QQ", 0x2000, (1 << 1) | (1 << 3) | 1)
        elf = ve.Elf(blob, ve.ET_DYN, 0, [], [], None, None)
        self.assertEqual([r.offset for r in ve._read_relr(elf, 0, len(blob), "t")],
                         [0x2000, 0x2008, 0x2018])


class Fixture1RelocationAndConstructor(Base):
    """ADR 0101 negative fixture 1: relocation or constructor before validation."""

    def test_reading_relocated_slot_fails(self):
        entry = refuse(Asm().func("_arx_entry").load_rip("slot").test_eax().jne(".Lrefuse")
                       .jmp("_start"))
        self.assertCodes(run(spec(entry)), "relocated-access", "writable-access", "protected-access")

    def test_reading_got_and_mutable_global_fails(self):
        for label, codes in (("got_entry", ("protected-access", "writable-access")),
                             ("mutable", ("writable-access",))):
            with self.subTest(label=label):
                entry = Asm().func("_arx_entry").load_rip(label).jmp("_start")
                self.assertCodes(run(spec(entry)), *codes)

    def test_lea_of_writable_data_fails(self):
        entry = Asm().func("_arx_entry").lea_rip("mutable").jmp("_start")
        self.assertCodes(run(spec(entry)), "writable-access")

    def test_irelative_and_non_relative_relocations_fail(self):
        self.assertCodes(run(spec(extra_relocs=[("mutable", ve.R_X86_64_IRELATIVE, "app_main")])),
                         "reloc-irelative")
        self.assertCodes(run(spec(extra_relocs=[("mutable", 1, None)])), "reloc-type")
        self.assertCodes(run(spec(jmprel=True)), "dt-jmprel")

    def test_text_relocation_fails(self):
        self.assertCodes(run(spec(extra_relocs=[("app_main", ve.R_X86_64_RELATIVE, None)])),
                         "reloc-in-readonly")

    def test_entry_at_start_or_constructor_fails(self):
        self.assertCodes(run(spec(e_entry="_start")), "entry-mismatch", "entry-is-handoff")
        report = run(spec(ctor="app_main", e_entry="app_main"))
        self.assertCodes(report, "entry-mismatch", "entry-is-constructor")
        self.assertEqual(sum(v.code == "entry-is-constructor" for v in report.violations), 1)

    def test_branch_to_constructor_inside_entry_section_fails(self):
        entry = (Asm().func("_arx_entry").call("ctor_fn").jmp("_start")
                 .func("ctor_fn").xor_eax().ret())
        self.assertCodes(run(spec(entry, ctor="ctor_fn")), "branch-to-constructor")

    def test_absolute_memory_operand_fails(self):
        entry = Asm().func("_arx_entry").abs_load(se.RODATA_ADDR).jmp("_start")
        self.assertCodes(run(spec(entry)), "absolute-memory")


class OperandExtent(Base):
    """RIP-relative accesses are checked over their full byte width."""

    def test_eight_byte_read_straddling_a_relocated_slot_fails(self):
        entry = Asm().func("_arx_entry").load_rip("slot", -4).jmp("_start")
        self.assertCodes(run(spec(entry)), "relocated-access", "writable-access")

    def test_sixteen_byte_read_is_checked_past_eight_bytes(self):
        # [slot-8, slot+8): the first 8 bytes are read-only code, the rest is the slot.
        entry = Asm().func("_arx_entry").movdqu_rip("slot", -8).jmp("_start")
        self.assertCodes(run(spec(entry)), "relocated-access", "writable-access")

    def test_four_byte_read_ending_at_the_segment_boundary_passes(self):
        entry = Asm().func("_arx_entry").load_rip_eax("slot", -4).jmp("_start")
        self.assertPass(run(spec(entry)))

    def test_access_width_derivation(self):
        cases = {
            "mov    0x10(%rip),%rax": 8, "mov    0x10(%rip),%eax": 4, "movb   $0x1,0x10(%rip)": 1,
            "movw   $0x1,0x10(%rip)": 2, "cmpl   $0x1,0x10(%rip)": 4, "movzbl 0x10(%rip),%eax": 1,
            "movswq 0x10(%rip),%rax": 2, "movdqu 0x10(%rip),%xmm0": 16, "push   0x10(%rip)": 8,
            "sete   0x10(%rip)": 1, "cmovne 0x10(%rip),%ecx": 4, "btl    $0x3,0x10(%rip)": 4,
            "bt     %eax,0x10(%rip)": None, "shl    0x10(%rip)": None,
        }
        for text, width in cases.items():
            with self.subTest(text=text):
                self.assertEqual(ve.access_width(ve.parse_insn_text(0, b"\x90", text)), width)


class Fixture2LibcAllocatorTls(Base):
    """ADR 0101 negative fixture 2: libc, allocator or TLS before validation."""

    def test_call_outside_entry_section_fails(self):
        entry = Asm().func("_arx_entry").call("app_main").jmp("_start")
        self.assertCodes(run(spec(entry)), "branch-outside-entry")

    def test_jump_outside_entry_section_fails(self):
        entry = Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne("app_main").jmp("_start")
        self.assertCodes(run(spec(entry)), "branch-outside-entry")

    def test_fs_canary_read_fails(self):
        entry = Asm().func("_arx_entry").fs_canary().jmp("_start")
        self.assertCodes(run(spec(entry)), "tls-access")


class Fixture4RefusalTermination(Base):
    """ADR 0101 negative fixture 4: a refusal branch falls through."""

    def test_exit_group_without_ud2_fails(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
                 .jmp("_start").label(".Lrefuse").mov_edi(3).mov_eax(231).syscall())
        self.assertCodes(run(spec(entry)), "exit-without-ud2", "refusal-fallthrough-to-app")

    def test_refusal_without_exit_group_falls_off_section(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
                 .jmp("_start").label(".Lrefuse").mov_edi(3))
        self.assertCodes(run(spec(entry)), "falls-off-entry-section")

    def test_exit_status_other_than_three_fails(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
                 .jmp("_start").label(".Lrefuse").mov_edi(1).mov_eax(231).syscall().ud2())
        self.assertCodes(run(spec(entry)), "exit-status")

    def test_non_immediate_exit_status_fails(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
                 .jmp("_start").label(".Lrefuse").mov_edi_from_eax().mov_eax(231).syscall().ud2())
        self.assertCodes(run(spec(entry)), "exit-status")

    def test_jump_straight_to_trap_fails(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Ltrap")
                 .jmp("_start").mov_edi(3).mov_eax(231).syscall().label(".Ltrap").ud2())
        self.assertCodes(run(spec(entry)), "bare-ud2")

    def test_root_ret_fails(self):
        entry = Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne("_start_ret").jmp("_start") \
            .label("_start_ret").ret()
        self.assertCodes(run(spec(entry)), "root-ret")

    def test_no_handoff_fails(self):
        entry = refuse(Asm().func("_arx_entry"))
        self.assertCodes(run(spec(entry)), "no-handoff")

    def test_handoff_must_be_root_unconditional_jmp(self):
        cases = {
            "handoff-not-jmp": refuse(Asm().func("_arx_entry").mov_eax(102).syscall().test_eax()
                                      .je("_start")),
            "handoff-from-helper": Asm().func("_arx_entry").call("helper").func("helper").jmp("_start"),
        }
        for code, entry in cases.items():
            with self.subTest(code=code):
                self.assertCodes(run(spec(entry)), code)
        self.assertCodes(run(spec(Asm().func("_arx_entry").call("_start"))), "handoff-not-jmp")


class RefusalToApplication(Base):
    """A refusal or failed check must never continue into application code."""

    @staticmethod
    def entry(after_exit: str = None, check_target: str = ".Lrefuse") -> Asm:
        asm = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(check_target)
               .jmp("_start").label(".Lrefuse").mov_edi(3).mov_eax(231).syscall())
        if after_exit == "start":
            asm.jmp("_start")
        elif after_exit == "app":
            asm.jmp("app_entry")
        elif after_exit == "ud2":
            asm.ud2()
        return asm

    def test_refusal_that_jumps_to_start_fails(self):
        report = run(spec(self.entry("start")))
        self.assertCodes(report, "refusal-fallthrough-to-app", "exit-without-ud2")
        self.assertEqual(report.facts["handoff_edges"], [hex(se.ENTRY_BASE + 15)])  # only the success jmp

    def test_refusal_that_jumps_to_application_code_fails(self):
        report = run(spec(self.entry("app")))
        self.assertCodes(report, "refusal-fallthrough-to-app", "branch-outside-entry")
        self.assertTrue(any("app_entry" in v.detail for v in report.violations
                            if v.code == "refusal-fallthrough-to-app"))

    def test_refusal_that_runs_off_the_section_fails(self):
        self.assertCodes(run(spec(self.entry())), "refusal-fallthrough-to-app", "falls-off-entry-section")

    def test_failed_check_branching_to_application_code_fails(self):
        entry = self.entry("ud2", check_target="app_entry")
        self.assertCodes(run(spec(entry)), "check-branch-to-app", "branch-outside-entry")

    def test_failed_check_branching_to_start_fails(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne("_start")
                 .jmp("_start"))
        self.assertCodes(run(spec(entry)), "check-branch-to-app", "handoff-not-jmp")

    def test_terminated_refusal_passes(self):
        self.assertPass(run(spec(self.entry("ud2"))))


class SyscallAudit(Base):
    def test_non_immediate_syscall_number_fails(self):
        entry = Asm().func("_arx_entry").mov_rax_from_rdi().syscall().jmp("_start")
        self.assertCodes(run(spec(entry)), "syscall-nonconstant")

    def test_syscall_return_value_is_not_a_constant(self):
        entry = Asm().func("_arx_entry").mov_eax(102).syscall().syscall().jmp("_start")
        self.assertCodes(run(spec(entry)), "syscall-nonconstant")

    def test_constant_must_be_in_the_same_basic_block(self):
        entry = (Asm().func("_arx_entry").mov_eax(102).label(".Lmid").syscall()
                 .test_eax().jne(".Lmid").jmp("_start"))
        self.assertCodes(run(spec(entry)), "syscall-nonconstant")

    def test_disallowed_syscalls_fail(self):
        for nr in (1, 9, 10, 56, 57, 59, 60, 101, 105, 106, 126, 157, 158):
            with self.subTest(nr=nr):
                entry = Asm().func("_arx_entry").mov_eax(nr).syscall().jmp("_start")
                self.assertCodes(run(spec(entry)), "syscall-forbidden")

    def test_legacy_syscall_abis_fail(self):
        for asm in (Asm().func("_arx_entry").mov_eax(39).int80().jmp("_start"),
                    Asm().func("_arx_entry").mov_eax(39).sysenter().jmp("_start")):
            self.assertCodes(run(spec(asm)), "legacy-syscall")


class ControlFlow(Base):
    def test_indirect_call_and_jmp_fail(self):
        for asm in (Asm().func("_arx_entry").lea_rip("_arx_entry").call_rax().jmp("_start"),
                    Asm().func("_arx_entry").lea_rip("_arx_entry").jmp_rax()):
            self.assertCodes(run(spec(asm)), "indirect-branch")

    def test_forbidden_instruction_fails(self):
        self.assertCodes(run(spec(Asm().func("_arx_entry").hlt())), "forbidden-instruction")
        self.assertCodes(run(spec(Asm().func("_arx_entry").rdmsr().jmp("_start"))), "forbidden-instruction")

    def test_unknown_instruction_fails_closed(self):
        for asm in (Asm().func("_arx_entry").cpuid().jmp("_start"),
                    Asm().func("_arx_entry").rdtsc().jmp("_start")):
            self.assertCodes(run(spec(asm)), "unknown-instruction")

    def test_recursive_helper_fails(self):
        entry = (Asm().func("_arx_entry").call("helper").jmp("_start")
                 .func("helper").mov_eax(39).syscall().test_eax().jne(".Lout").call("helper")
                 .label(".Lout").ret())
        self.assertCodes(run(spec(entry)), "recursive-call")

    def test_branch_into_instruction_middle_fails(self):
        entry = Asm().func("_arx_entry").mov_eax(39).jmp("_arx_entry", 1)
        self.assertCodes(run(spec(entry)), "branch-misaligned")


class EntrySymbolsAndSection(Base):
    def test_stripped_binary_fails(self):
        self.assertCodes(run(spec(symtab=False)), "missing-symtab")

    def test_missing_entry_or_handoff_symbol_fails(self):
        self.assertCodes(run(spec(), entry_symbol="_nope"), "missing-symbol")
        self.assertCodes(run(spec(), handoff_symbol="_nope"), "missing-symbol")

    def test_entry_section_must_exist_and_be_read_only_code(self):
        self.assertCodes(run(spec(entry_section=".text.other")), "entry-section-missing")
        self.assertCodes(run(spec(entry_writable=True)), "entry-section-flags")

    def test_handoff_inside_entry_section_fails(self):
        self.assertCodes(run(spec(), handoff_symbol="arx_check"), "handoff-in-entry-section")


GATE = "arx_entry_gate"


def gated_entry(*tokens: int, store: str = "movq", label: str = GATE, delta: int = 0) -> Asm:
    """An entry with one success edge per token, each storing it right before ``jmp _start``."""
    asm = Asm().func("_arx_entry")
    for i, token in enumerate(tokens or (1,)):
        asm.mov_eax(102).syscall().test_eax().jne(f".Lnext{i}")
        if store == "movq":
            asm.movq_rip_imm(label, token, delta)
        elif store == "movl":
            asm.movl_rip_imm(label, token, delta)
        elif store == "movb":
            asm.store_rip_byte(label, token)
        elif store == "reg":
            asm.store_rip_rax(label)
        asm.jmp("_start").label(f".Lnext{i}")
    return refuse(asm.jmp(".Lrefuse"))


class GateWrite(Base):
    def entry(self, *, gap: bool = False) -> Asm:
        asm = Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
        asm.movq_rip_imm(GATE, 1)
        if gap:
            asm.nop()
        return refuse(asm.jmp("_start"))

    def test_gate_store_immediately_before_handoff_passes(self):
        report = run(spec(self.entry()), allow_gate_write_symbol=GATE)
        self.assertPass(report)
        self.assertEqual(report.facts["gate_tokens_written"], [1])

    def test_gate_store_without_flag_fails(self):
        self.assertCodes(run(spec(self.entry())), "writable-access")

    def test_gate_store_not_immediately_before_handoff_fails(self):
        self.assertCodes(run(spec(self.entry(gap=True)), allow_gate_write_symbol=GATE),
                         "gate-write-misplaced")

    def test_gate_read_fails(self):
        entry = Asm().func("_arx_entry").load_rip(GATE).jmp("_start")
        self.assertCodes(run(spec(entry), allow_gate_write_symbol=GATE), "gate-write-misplaced")

    def test_gate_store_must_be_an_immediate(self):
        self.assertCodes(run(spec(gated_entry(store="reg")), allow_gate_write_symbol=GATE),
                         "gate-write-misplaced")

    def test_gate_store_must_cover_exactly_the_gate(self):
        cases = {
            "movb into an 8-byte gate": dict(store="movb"),
            "movq at gate+4 spills past the end": dict(store="movq", delta=4),
            "movq onto a 4-byte gate": dict(store="movq", label="small_gate"),
        }
        for name, kw in cases.items():
            with self.subTest(name=name):
                gate = kw.get("label", GATE)
                self.assertCodes(run(spec(gated_entry(**kw)), allow_gate_write_symbol=gate),
                                 "gate-write-extent")
        self.assertPass(run(spec(gated_entry(store="movl", label="small_gate")),
                            allow_gate_write_symbol="small_gate"))

    def test_gate_store_must_write_a_declared_token(self):
        self.assertCodes(run(spec(gated_entry(0)), allow_gate_write_symbol=GATE), "gate-token-unknown")
        report = run(spec(gated_entry(3), gated_text()), **ReservedPathReachability.OPTS)
        self.assertCodes(report, "gate-token-unknown", "gate-token-unwritten")

    def test_unreached_gate_store_must_still_precede_the_handoff(self):
        entry = (Asm().func("_arx_entry").jmp("_start").movq_rip_imm(GATE, 1).nop().jmp("_start"))
        self.assertCodes(run(spec(entry), allow_gate_write_symbol=GATE), "gate-write-misplaced")

    def test_gate_symbol_must_be_plain_zeroed_writable_data(self):
        for sym in ("arx_const", "slot", "dirty_gate"):
            with self.subTest(sym=sym):
                self.assertCodes(run(spec(), allow_gate_write_symbol=sym), "gate-symbol-invalid")


def gated_text(dispatch: str = "ok", rogue: str = None) -> Asm:
    asm = Asm().func("_start").call("role_gate").mov_edi(0).mov_eax(231).syscall().hlt()
    asm.func("role_gate")
    if dispatch == "ok":
        asm.load_rip(GATE).cmp_rax(1).jne(".Lout").label(".Lgate_call").call("service_run")
    elif dispatch == "mem":
        asm.cmpq_rip(GATE, 1).jne(".Lout").call("service_run")
    elif dispatch == "unchecked":
        asm.call("service_run")
    elif dispatch == "wrong":
        asm.load_rip(GATE).cmp_rax(2).jne(".Lout").call("service_run")
    elif dispatch == "ne":
        asm.load_rip(GATE).cmp_rax(1).je(".Lout").call("service_run")
    elif dispatch == "clobber":
        asm.load_rip(GATE).cmp_rax(1).add_eax(1).jne(".Lout").call("service_run")
    elif dispatch == "narrow":
        asm.load_rip(GATE).cmp_al(1).jne(".Lout").call("service_run")
    elif dispatch == "merge":
        asm.load_rip(GATE).cmp_rax(1).je(".Lcall").nop().label(".Lcall").call("service_run")
    elif dispatch == "indirect":
        asm.load_rip(GATE).cmp_rax(1).jne(".Lout").lea_rip("service_run").call_rax()
    elif dispatch == "fallthrough":
        asm.load_rip(GATE).cmp_rax(1).jne(".Lout")  # .Lout then pads into service_run
    elif dispatch == "two":
        (asm.load_rip(GATE).cmp_rax(1).jne(".Lnext").call("service_run").ret()
         .label(".Lnext").cmp_rax(2).jne(".Lout").call("stop_cleanup"))
    elif dispatch == "unknown":
        asm.load_rip(GATE).cmp_rax(1).jne(".Lout").cpuid().call("service_run")
    asm.label(".Lout")
    if dispatch != "fallthrough":
        asm.ret()
    else:
        asm.nop()
    asm.func("service_run").xor_eax().label(".Lsvc_mid").ret()
    if dispatch == "two":
        asm.func("stop_cleanup").xor_eax().ret()
    if rogue == "call":
        asm.func("rogue").call("service_run").ret()
    elif rogue == "jmp":
        asm.func("rogue").jmp("service_run")
    elif rogue == "lea":
        asm.func("rogue").lea_rip("service_run").ret()
    elif rogue == "mid":
        asm.func("rogue").jmp(".Lsvc_mid")
    elif rogue == "write":
        asm.func("rogue").movq_rip_imm(GATE, 1).ret()
    elif rogue == "lea_gate":
        asm.func("rogue").lea_rip(GATE).ret()
    elif rogue == "read_gate":
        asm.func("rogue").load_rip(GATE).ret()
    elif rogue == "caller_mid":
        asm.func("rogue").jmp(".Lgate_call")
    elif rogue == "reenter":
        asm.func("rogue").jmp("_arx_entry")
    elif rogue == "reenter_pad":
        asm.func("rogue").jmp("_arx_entry", -1)  # the padding just before the entry section
    return asm


class ReservedPathReachability(Base):
    OPTS = dict(gated_symbols=("service_run",), allow_gate_write_symbol=GATE,
                role_gates={"service_run": ve.RoleGate("service_run", "role_gate", 1)})

    def audit(self, dispatch: str = "ok", rogue: str = None, entry: Asm = None, **kw) -> ve.Report:
        return run(spec(entry if entry is not None else gated_entry(1), gated_text(dispatch, rogue), **kw),
                   **self.OPTS)

    def test_gate_checked_edge_passes(self):
        report = self.audit()
        self.assertPass(report)
        self.assertEqual([e["callers"] for e in report.facts["gated_edges"]], [["role_gate"]])
        self.assertEqual(report.facts["gate_tokens_written"], [1])

    def test_memory_compare_form_passes(self):
        self.assertPass(self.audit("mem"))

    def test_two_roles_with_distinct_tokens_pass(self):
        opts = dict(gated_symbols=("service_run", "stop_cleanup"), allow_gate_write_symbol=GATE,
                    role_gates={"service_run": ve.RoleGate("service_run", "role_gate", 1),
                                "stop_cleanup": ve.RoleGate("stop_cleanup", "role_gate", 2)})
        self.assertPass(run(spec(gated_entry(1, 2), gated_text("two")), **opts))
        self.assertCodes(run(spec(gated_entry(1), gated_text("two")), **opts), "gate-token-unwritten")

    def test_role_gate_must_check_the_right_token_on_the_equal_branch(self):
        cases = {
            "unchecked": "role-gate-unchecked",
            "wrong": "role-gate-wrong-token",
            "ne": "role-gate-inequal-branch",
            "clobber": "role-gate-unchecked",
            "narrow": "role-gate-unchecked",
            "merge": "role-gate-unchecked",
        }
        for dispatch, code in cases.items():
            with self.subTest(dispatch=dispatch):
                self.assertCodes(self.audit(dispatch), code)

    def test_compare_on_a_register_slice_must_cover_the_gate(self):
        opts = dict(gated_symbols=("service_run",), allow_gate_write_symbol="small_gate",
                    role_gates={"service_run": ve.RoleGate("service_run", "role_gate", 1)})
        entry = gated_entry(1, store="movl", label="small_gate")

        def text(compare: str) -> Asm:
            asm = Asm().func("_start").call("role_gate").mov_edi(0).mov_eax(231).syscall().hlt()
            asm.func("role_gate").load_rip_eax("small_gate")
            getattr(asm, compare)(1)
            return asm.jne(".Lout").call("service_run").label(".Lout").ret() \
                .func("service_run").xor_eax().ret()

        self.assertPass(run(spec(entry, text("cmp_eax")), **opts))
        self.assertCodes(run(spec(entry, text("cmp_ax")), **opts), "role-gate-unchecked")
        self.assertCodes(run(spec(entry, text("cmp_al")), **opts), "role-gate-unchecked")
        self.assertCodes(run(spec(entry, text("cmp_rax")), **opts), "role-gate-unchecked")

    def test_indirect_reach_from_caller_fails(self):
        self.assertCodes(self.audit("indirect"), "role-gate-indirect", "role-gate-address-taken")

    def test_fallthrough_into_gated_function_fails(self):
        self.assertCodes(self.audit("fallthrough"), "gated-fallthrough")

    def test_unknown_instruction_in_caller_fails_closed(self):
        # cpuid is outside the allowlist; the caller dataflow must not treat it as benign.
        self.assertCodes(self.audit("unknown"), "role-gate-caller-unknown-instruction")

    def test_unapproved_edges_fail(self):
        for rogue in ("call", "jmp", "lea", "mid"):
            with self.subTest(rogue=rogue):
                self.assertCodes(self.audit(rogue=rogue), "gated-edge")

    def test_gate_written_or_addressed_outside_entry_fails(self):
        for rogue in ("write", "lea_gate", "read_gate"):
            with self.subTest(rogue=rogue):
                self.assertCodes(self.audit(rogue=rogue), "gate-reference")
        self.assertCodes(self.audit(extra_relocs=[("mutable", ve.R_X86_64_RELATIVE, GATE)]),
                         "gate-address-in-data")

    def test_entering_caller_past_its_check_fails(self):
        self.assertCodes(self.audit(rogue="caller_mid"), "role-gate-caller-entered-mid")

    def test_reentering_the_entry_section_fails(self):
        self.assertCodes(self.audit(rogue="reenter"), "entry-section-reentered")

    def test_without_role_gate_the_edge_fails(self):
        self.assertCodes(run(spec(text=gated_text()), gated_symbols=("service_run",)), "gated-edge")

    def test_gated_address_in_data_fails(self):
        for kw in (dict(slot_target="service_run"), dict(relr_target="service_run"),
                   dict(rel_target="service_run")):
            with self.subTest(**kw):
                self.assertCodes(self.audit(**kw), "gated-address-in-data")

    def test_missing_gated_symbol_or_caller_fails(self):
        self.assertCodes(run(spec(text=gated_text()), gated_symbols=("nope",)), "gated-symbol-missing")
        self.assertCodes(run(spec(gated_entry(1), gated_text()), gated_symbols=("service_run",),
                             allow_gate_write_symbol=GATE,
                             role_gates={"service_run": ve.RoleGate("service_run", "nope", 1)}),
                         "gate-caller-missing")

    def test_inconsistent_role_gate_options_are_bad_arguments(self):
        s = spec(gated_entry(1), gated_text())
        rg = ve.RoleGate("service_run", "role_gate", 1)
        self.assertBadArguments(s, gated_symbols=("service_run",), role_gates={"service_run": rg})
        self.assertBadArguments(s, allow_gate_write_symbol=GATE, role_gates={"service_run": rg})
        self.assertBadArguments(s, gated_symbols=("service_run",), allow_gate_write_symbol=GATE,
                                role_gates={"service_run": ve.RoleGate("service_run", "role_gate", 0)})
        self.assertBadArguments(s, gated_symbols=("service_run", "app_main"), allow_gate_write_symbol=GATE,
                                role_gates={"service_run": rg,
                                            "app_main": ve.RoleGate("app_main", "role_gate", 1)})


def split_gated_text(tail: str = "xor", nops: int = 0, gap: int = 0, fill: int = 0x90,
                     rogue: bool = False) -> Asm:
    """``role_gate`` in ``.text`` and ``service_run`` in ``.text.svc`` right after it.

    ``tail`` is the last instruction of ``role_gate``: ``xor`` falls off its end,
    ``ret`` does not. ``nops`` listed ``nop`` instructions follow it in ``.text``;
    ``gap`` raw ``fill`` bytes sit between the two sections, outside both.
    """
    asm = Asm().func("_start").call("role_gate").mov_edi(0).mov_eax(231).syscall().hlt()
    asm.func("role_gate").load_rip(GATE).cmp_rax(1).jne(".Lout").call("service_run").label(".Lout")
    asm.xor_eax() if tail == "xor" else asm.ret()
    for _ in range(nops):
        asm.nop()
    asm.section(".text.svc", gap, fill).func("service_run").xor_eax().ret()
    if rogue:
        asm.func("rogue").jmp("service_run", -1).ret()  # into the padding that slides into service_run
    return asm


def prelude_entry(tail: str = "xor", nops: int = 0, gap: int = 0, fill: int = 0x90) -> Asm:
    """``.text.pre`` code directly below ``.text.arx_entry``, then the gated entry."""
    asm = Asm(".text.pre").func("pre_fn").xor_eax()
    if tail == "ret":
        asm.ret()
    for _ in range(nops):
        asm.nop()
    return asm.section(".text.arx_entry", gap, fill).extend(gated_entry(1))


class CrossSectionFallthrough(Base):
    """Fallthrough is checked by virtual address across every executable section."""

    OPTS = ReservedPathReachability.OPTS

    def gated(self, **kw) -> ve.Report:
        return run(spec(gated_entry(1), split_gated_text(**kw)), **self.OPTS)

    def entry(self, rogue: str = None, **kw) -> ve.Report:
        return run(spec(prelude_entry(**kw), gated_text(rogue=rogue)), **self.OPTS)

    def test_fallthrough_split_across_two_contiguous_sections_fails(self):
        # Astra R2: the per-section tracker saw no predecessor in .text.svc.
        report = self.gated()
        self.assertCodes(report, "gated-fallthrough")
        self.assertTrue(any("xor" in v.detail for v in report.violations if v.code == "gated-fallthrough"))

    def test_fallthrough_through_nop_padding_across_sections_fails(self):
        for name, kw in {"listed nops": dict(nops=3), "raw nop gap": dict(gap=5),
                         "nops and raw gap": dict(nops=2, gap=3),
                         "raw zero gap": dict(gap=4, fill=0)}.items():
            with self.subTest(name=name):
                self.assertCodes(self.gated(**kw), "gated-fallthrough")

    def test_trap_padding_stops_the_fallthrough(self):
        for fill, gap in ((0xCC, 4), (0xF4, 1)):
            with self.subTest(fill=fill):
                self.assertPass(self.gated(gap=gap, fill=fill))

    def test_ret_then_alignment_padding_across_sections_passes(self):
        for name, kw in {"contiguous": dict(), "listed nops": dict(nops=3), "raw nop gap": dict(gap=5),
                         "raw zero gap": dict(gap=4, fill=0), "both": dict(nops=2, gap=3)}.items():
            with self.subTest(name=name):
                self.assertPass(self.gated(tail="ret", **kw))

    def test_branch_into_padding_before_gated_function_fails(self):
        for name, kw in {"raw gap": dict(gap=4), "listed nops": dict(nops=4)}.items():
            with self.subTest(name=name):
                self.assertCodes(self.gated(tail="ret", rogue=True, **kw), "gated-edge")

    def test_fallthrough_from_a_preceding_section_into_the_entry_fails(self):
        for name, kw in {"contiguous": dict(), "listed nops": dict(nops=2), "raw nop gap": dict(gap=3)}.items():
            with self.subTest(name=name):
                self.assertCodes(self.entry(**kw), "entry-section-reentered")
        self.assertPass(self.entry(tail="ret", gap=3))
        self.assertPass(self.entry(tail="ret", nops=2))

    def test_branch_into_padding_before_the_entry_fails(self):
        self.assertCodes(self.entry(tail="ret", gap=3, rogue="reenter_pad"), "entry-section-reentered")


class LoadCoverage(Base):
    """Every byte of each audited range is uniquely, continuously mapped with the right flags."""

    ENTRY_END = se.ENTRY_BASE + se.good_entry().layout(se.ENTRY_BASE, ".text.arx_entry")[2]
    TEXT_END = se.TEXT_BASE + se.start_text().layout(se.TEXT_BASE, ".text")[2]
    RX = ve.PF_R | ve.PF_X
    ARX = se.RODATA_ADDR  # arx_check reads 8 bytes at arx_const

    def test_second_load_overlapping_the_last_entry_byte_fails(self):
        last = self.ENTRY_END - 1
        report = run(spec(extra_loads=[(self.RX, last, last, 1, 1)]))
        self.assertCodes(report, "entry-section-segment", "load-overlap")

    def test_second_load_overlapping_the_last_code_section_byte_fails(self):
        last = self.TEXT_END - 1
        report = run(spec(extra_loads=[(self.RX, last, last, 1, 1)]), gated_symbols=("app_main",))
        self.assertCodes(report, "section-mapping", "load-overlap")

    def test_eight_byte_read_across_an_unmapped_two_byte_gap_fails(self):
        # [0x800, 0x803) and [0x805, 0x808) are read-only; 0x803 and 0x804 are unmapped.
        loads = [(ve.PF_R, 0, self.ARX + 3), (ve.PF_R, self.ARX + 5, 0x1000 - (self.ARX + 5))]
        self.assertCodes(run(spec(r_loads=loads)), "rip-unmapped")

    def test_read_spanning_a_writable_middle_segment_fails(self):
        loads = [(ve.PF_R, 0, self.ARX + 3), (ve.PF_R | ve.PF_W, self.ARX + 3, 2),
                 (ve.PF_R, self.ARX + 5, 0x1000 - (self.ARX + 5))]
        self.assertCodes(run(spec(r_loads=loads)), "writable-access")

    def test_read_spanning_contiguous_read_only_segments_passes(self):
        loads = [(ve.PF_R, 0, self.ARX + 4), (ve.PF_R, self.ARX + 4, 0x1000 - (self.ARX + 4))]
        self.assertPass(run(spec(r_loads=loads)))

    def test_map_range_checks_every_byte(self):
        segs = [ve.Segment(ve.PT_LOAD, ve.PF_R, 0, 0x100, 0x3, 0x3),
                ve.Segment(ve.PT_LOAD, ve.PF_R, 0, 0x105, 0x3, 0x3),
                ve.Segment(ve.PT_LOAD, ve.PF_R | ve.PF_X, 0, 0x200, 0x10, 0x20),
                ve.Segment(ve.PT_LOAD, ve.PF_R | ve.PF_X, 0, 0x20F, 0x1, 0x1)]
        elf = ve.Elf(b"", ve.ET_DYN, 0, segs, [], None, None)
        gap = ve.map_range(elf, 0x100, 0x108)
        self.assertTrue(gap.gap and not gap.overlap)
        self.assertFalse(ve.map_range(elf, 0x100, 0x103).gap)
        over = ve.map_range(elf, 0x208, 0x210)
        self.assertTrue(over.overlap)
        self.assertTrue(ve.map_range(elf, 0x210, 0x214).not_file_backed)
        self.assertTrue(ve.map_range(elf, 0x200, 0x200).invalid)
        self.assertTrue(ve.map_range(elf, (1 << 64) - 4, (1 << 64) + 4).invalid)
        self.assertIn("two PT_LOAD segments map the same byte inside it",
                      ve.range_problems(over, ve.PF_X, ve.PF_W, file_backed=True, single=False))
        self.assertEqual(ve.range_problems(ve.map_range(elf, 0x200, 0x208), ve.PF_R | ve.PF_X, ve.PF_W,
                                           file_backed=True, single=True), [])


def patch_section(data: bytes, name: str, offset: int) -> bytes:
    """Return ``data`` with section ``name``'s ``sh_offset`` set to ``offset``."""
    elf = ve.parse_elf(data)
    (index,) = [s.index for s in elf.sections if s.name == name]
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    out = bytearray(data)
    struct.pack_into("<Q", out, e_shoff + index * 64 + 24, offset)
    return bytes(out)


class RelocationViews(Base):
    """The dynamic tables and the SHF_ALLOC relocation sections hold the same extents and slots."""

    TWO = dict(extra_relocs=[("mutable", ve.R_X86_64_RELATIVE, "_start")])

    def test_zero_dt_relasz_against_a_full_rela_dyn_fails(self):
        # Astra R2: this audited ok=True and counted one relocation.
        report = run(spec(dyn_patch={ve.DT_RELASZ: 0}))
        self.assertCodes(report, "reloc-view-mismatch")

    def test_dynamic_table_missing_or_adding_a_slot_fails(self):
        cases = {
            "DT_RELASZ drops the second entry": dict(dyn_patch={ve.DT_RELASZ: 24}, **self.TWO),
            "DT_RELA starts at the second entry": dict(dyn_patch={ve.DT_RELA: se.RELA_ADDR + 24,
                                                                  ve.DT_RELASZ: 24}, **self.TWO),
            "DT_RELASZ covers an extra entry": dict(dyn_patch={ve.DT_RELASZ: 48}),
            "no .rela.dyn section header": dict(omit_sections=(".rela.dyn",)),
        }
        for name, kw in cases.items():
            with self.subTest(name=name):
                self.assertCodes(run(spec(**kw)), "reloc-view-mismatch")

    def test_rel_and_relr_extents_must_match_their_sections(self):
        cases = {
            "DT_RELSZ 0": dict(rel_target="app_main", dyn_patch={ve.DT_RELSZ: 0}),
            "DT_RELRSZ 0": dict(relr_target="_start", dyn_patch={ve.DT_RELRSZ: 0}),
            "no .rel.dyn": dict(rel_target="app_main", omit_sections=(".rel.dyn",)),
            "no .relr.dyn": dict(relr_target="_start", omit_sections=(".relr.dyn",)),
        }
        for name, kw in cases.items():
            with self.subTest(name=name):
                self.assertCodes(run(spec(**kw)), "reloc-view-mismatch")

    def test_same_extent_with_different_slots_fails(self):
        # .rela.dyn keeps the dynamic table's address and size, but its sh_offset
        # points at another record, so the section view names a different slot.
        data, listing = se.build(spec())
        decoy = bytearray(data)
        struct.pack_into("<QQq", decoy, se.STALE_ADDR, se.DATA_SYMBOLS["mutable"][0], ve.R_X86_64_RELATIVE,
                         se.ENTRY_BASE)
        report = ve.audit(patch_section(bytes(decoy), ".rela.dyn", se.STALE_ADDR), listing, ve.Options())
        self.assertCodes(report, "reloc-view-mismatch")

    def test_matching_views_pass(self):
        self.assertPass(run(spec()))
        self.assertPass(run(spec(**self.TWO)))
        self.assertPass(run(spec(relr_target="_start", rel_target="app_main")))


class ListingIntegrity(Base):
    def audit_with(self, mutate) -> None:
        data, listing = se.build(spec())
        ve.audit(data, mutate(list(listing)), ve.Options())

    def assertListingError(self, mutate, code: str) -> None:
        with self.assertRaises(ve.AuditError) as cm:
            self.audit_with(mutate)
        self.assertEqual(cm.exception.code, code)

    @staticmethod
    def insn_index(listing, needle):
        return next(i for i, line in enumerate(listing) if needle in line)

    def test_byte_mismatch_is_refused(self):
        def mutate(listing):
            i = self.insn_index(listing, "mov    $0x66,%eax")
            listing[i] = listing[i].replace("b8 66", "b8 67", 1)
            return listing
        self.assertListingError(mutate, "listing-bytes-mismatch")

    def test_gap_is_refused(self):
        def mutate(listing):
            del listing[self.insn_index(listing, "test   %eax,%eax")]
            return listing
        self.assertListingError(mutate, "listing-gap")

    def test_missing_section_and_unexpected_line_are_refused(self):
        self.assertListingError(lambda listing: [], "listing-section-missing")
        self.assertListingError(lambda listing: listing + ["\t..."], "listing-parse")

    def test_rip_comment_mismatch_is_refused(self):
        def mutate(listing):
            i = self.insn_index(listing, "# 800 <arx_const>")
            listing[i] = listing[i].replace("# 800", "# 808")
            return listing
        self.assertListingError(mutate, "listing-parse")

    def test_missing_listing_is_refused(self):
        data, _ = se.build(spec())
        with self.assertRaises(ve.AuditError) as cm:
            ve.audit(data, None, ve.Options())
        self.assertEqual(cm.exception.code, "disassembler-unavailable")

    def test_objdump_command_is_pinned(self):
        self.assertEqual(ve.objdump_command("objdump", "bin", [".text.arx_entry"]),
                         ["objdump", "-d", "-z", "-w", "--insn-width=16", "-j", ".text.arx_entry",
                          "--", "bin"])

    def test_gnu_objdump_prefix_forms_parse(self):
        cases = {
            "notrack jmp *%rax": ("jmp", "indirect"),
            "bnd jmp 1000 <_start>": ("jmp", "jmp"),
            "cs nopw 0x0(%rax,%rax,1)": ("nopw", "plain"),
            "rep stos %al,%es:(%rdi)": ("stos", "plain"),
            "je,pt  1000 <x+0x4>": ("je", "jcc"),
            "lret": ("lret", "forbidden"),
            "xbegin 1000 <x>": ("xbegin", "forbidden"),
            "int3": ("int3", "forbidden"),
            "cpuid": ("cpuid", "unknown"),
            "wrfsbase %rax": ("wrfsbase", "forbidden"),
            "iretq": ("iretq", "forbidden"),
            "movzbl 0x1(%rip),%eax": ("movzbl", "plain"),
            "cmovne %ecx,%eax": ("cmovne", "plain"),
            "xorl   %eax,%eax": ("xorl", "plain"),
        }
        for text, (mnemonic, kind) in cases.items():
            with self.subTest(text=text):
                insn = ve.parse_insn_text(0x10, b"\x90", text)
                self.assertEqual((insn.mnemonic, ve.classify(insn)), (mnemonic, kind))


class CommandLine(Base):
    def setUp(self):
        root = os.environ.get("TMP") or os.environ.get("TEMP") or None
        self.tmp = tempfile.TemporaryDirectory(prefix="arx-entry-verify-", dir=root)
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, s: Spec):
        data, listing = se.build(s)
        binary, dis = self.dir / "fixture.elf", self.dir / "fixture.dis"
        binary.write_bytes(data)
        dis.write_text("\n".join(listing) + "\n", encoding="utf-8")
        return str(binary), str(dis)

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = ve.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_pass_and_fail_exit_codes_with_json(self):
        binary, dis = self.write(spec())
        status, out, _ = self.main(binary, "--disassembly", dis, "--json")
        self.assertEqual(status, ve.EXIT_PASS)
        self.assertTrue(json.loads(out)["ok"])
        binary, dis = self.write(spec(interp=True))
        status, out, _ = self.main(binary, "--disassembly", dis, "--json")
        self.assertEqual(status, ve.EXIT_VIOLATION)
        self.assertIn("pt-interp", {v["code"] for v in json.loads(out)["violations"]})

    def test_human_output_names_each_violation(self):
        binary, dis = self.write(spec(gnu_stack="x"))
        status, out, err = self.main(binary, "--disassembly", dis)
        self.assertEqual(status, ve.EXIT_VIOLATION)
        self.assertIn("FAIL exec-stack", err)
        self.assertIn("verify_entry: FAIL fixture.elf", out)

    def test_audit_errors_exit_two(self):
        binary, dis = self.write(spec())
        missing = str(self.dir / "no-such-objdump")
        status, out, _ = self.main(binary, "--objdump", missing, "--json")
        self.assertEqual((status, json.loads(out)["error"]["code"]), (ve.EXIT_ERROR, "disassembler-failed"))
        for bad in ("x", "a=b", "a=b:zz", "a=:1"):
            with self.subTest(bad=bad):
                status, out, _ = self.main(binary, "--disassembly", dis, "--role-gate", bad, "--json")
                self.assertEqual((status, json.loads(out)["error"]["code"]), (ve.EXIT_ERROR, "bad-arguments"))
        (self.dir / "junk").write_bytes(b"junk")
        status, out, _ = self.main(str(self.dir / "junk"), "--disassembly", dis, "--json")
        self.assertEqual((status, json.loads(out)["error"]["code"]), (ve.EXIT_ERROR, "not-elf"))

    def test_gated_options_on_command_line(self):
        binary, dis = self.write(spec(gated_entry(1), gated_text(rogue="call")))
        base = [binary, "--disassembly", dis, "--json", "--gated-symbol", "service_run",
                "--role-gate", "service_run=role_gate:1", "--allow-gate-write-symbol", GATE]
        status, out, _ = self.main(*base)
        self.assertEqual(status, ve.EXIT_VIOLATION)
        self.assertEqual({v["code"] for v in json.loads(out)["violations"]}, {"gated-edge"})
        binary, dis = self.write(spec(gated_entry(1), gated_text()))
        status, out, _ = self.main(binary, "--disassembly", dis, "--json", "--gated-symbol", "service_run",
                                   "--role-gate", "service_run=role_gate:1", "--allow-gate-write-symbol", GATE)
        self.assertEqual(status, ve.EXIT_PASS, out)


if __name__ == "__main__":
    unittest.main()
