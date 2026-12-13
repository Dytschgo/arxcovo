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
        self.assertCodes(run(spec(ctor="app_main", e_entry="app_main")),
                         "entry-mismatch", "entry-is-constructor")

    def test_branch_to_constructor_inside_entry_section_fails(self):
        entry = (Asm().func("_arx_entry").call("ctor_fn").jmp("_start")
                 .func("ctor_fn").xor_eax().ret())
        self.assertCodes(run(spec(entry, ctor="ctor_fn")), "branch-to-constructor")

    def test_absolute_memory_operand_fails(self):
        entry = Asm().func("_arx_entry").abs_load(se.RODATA_ADDR).jmp("_start")
        self.assertCodes(run(spec(entry)), "absolute-memory")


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
        self.assertCodes(run(spec(entry)), "exit-without-ud2")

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


class GateWrite(Base):
    def entry(self, *, store_first: bool = True, gap: bool = False) -> Asm:
        asm = Asm().func("_arx_entry").mov_eax(102).syscall().test_eax().jne(".Lrefuse")
        if store_first:
            asm.store_rip_byte("arx_gate")
        if gap:
            asm.nop()
        return refuse(asm.jmp("_start"))

    def test_gate_store_immediately_before_handoff_passes(self):
        self.assertPass(run(spec(self.entry()), allow_gate_write_symbol="arx_gate"))

    def test_gate_store_without_flag_fails(self):
        self.assertCodes(run(spec(self.entry())), "writable-access")

    def test_gate_store_not_immediately_before_handoff_fails(self):
        self.assertCodes(run(spec(self.entry(gap=True)), allow_gate_write_symbol="arx_gate"),
                         "gate-write-misplaced")

    def test_gate_read_fails(self):
        entry = Asm().func("_arx_entry").load_rip("arx_gate").jmp("_start")
        self.assertCodes(run(spec(entry), allow_gate_write_symbol="arx_gate"), "gate-write-misplaced")

    def test_gate_symbol_must_be_plain_writable_data(self):
        for sym in ("arx_const", "slot"):
            with self.subTest(sym=sym):
                self.assertCodes(run(spec(), allow_gate_write_symbol=sym), "gate-symbol-invalid")


def gated_text(*, rogue: str = None) -> Asm:
    asm = (Asm().func("_start").call("role_gate").mov_edi(0).mov_eax(231).syscall().hlt()
           .func("role_gate").call("service_run").ret()
           .func("service_run").xor_eax().label(".Lsvc_mid").ret())
    if rogue == "call":
        asm.func("rogue").call("service_run").ret()
    elif rogue == "jmp":
        asm.func("rogue").jmp("service_run")
    elif rogue == "lea":
        asm.func("rogue").lea_rip("service_run").ret()
    elif rogue == "mid":
        asm.func("rogue").jmp(".Lsvc_mid")
    return asm


class ReservedPathReachability(Base):
    OPTS = dict(gated_symbols=("service_run",), role_gate_callers={"service_run": {"role_gate"}})

    def test_only_approved_edge_passes(self):
        report = run(spec(text=gated_text()), **self.OPTS)
        self.assertPass(report)
        self.assertEqual([e["callers"] for e in report.facts["gated_edges"]], [["role_gate"]])

    def test_unapproved_edges_fail(self):
        for rogue in ("call", "jmp", "lea", "mid"):
            with self.subTest(rogue=rogue):
                self.assertCodes(run(spec(text=gated_text(rogue=rogue)), **self.OPTS), "gated-edge")

    def test_without_approved_caller_the_gate_edge_fails(self):
        self.assertCodes(run(spec(text=gated_text()), gated_symbols=("service_run",)), "gated-edge")

    def test_gated_address_in_data_fails(self):
        self.assertCodes(run(spec(text=gated_text(), slot_target="service_run"), **self.OPTS),
                         "gated-address-in-data")

    def test_missing_gated_symbol_or_caller_fails(self):
        self.assertCodes(run(spec(text=gated_text()), gated_symbols=("nope",)), "gated-symbol-missing")
        self.assertCodes(run(spec(text=gated_text()), gated_symbols=("service_run",),
                             role_gate_callers={"service_run": {"nope"}}), "gate-caller-missing")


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
        }
        for text, (mnemonic, kind) in cases.items():
            with self.subTest(text=text):
                insn = ve.parse_insn_text(0x10, b"\x90", text)
                self.assertEqual((insn.mnemonic, ve.classify(insn)), (mnemonic, kind))

    def test_relr_decoding(self):
        blob = struct.pack("<QQ", 0x2000, (1 << 1) | (1 << 3) | 1)
        elf = ve.Elf(blob, ve.ET_DYN, 0, [], [], None, None)
        self.assertEqual([r.offset for r in ve._read_relr(elf, 0, len(blob), "t")],
                         [0x2000, 0x2008, 0x2018])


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
        status, out, _ = self.main(binary, "--disassembly", dis, "--role-gate-caller", "x", "--json")
        self.assertEqual((status, json.loads(out)["error"]["code"]), (ve.EXIT_ERROR, "bad-arguments"))
        (self.dir / "junk").write_bytes(b"junk")
        status, out, _ = self.main(str(self.dir / "junk"), "--disassembly", dis, "--json")
        self.assertEqual((status, json.loads(out)["error"]["code"]), (ve.EXIT_ERROR, "not-elf"))

    def test_gated_options_on_command_line(self):
        binary, dis = self.write(spec(text=gated_text(rogue="call")))
        base = [binary, "--disassembly", dis, "--json", "--gated-symbol", "service_run",
                "--role-gate-caller", "service_run=role_gate"]
        status, out, _ = self.main(*base)
        self.assertEqual(status, ve.EXIT_VIOLATION)
        self.assertEqual({v["code"] for v in json.loads(out)["violations"]}, {"gated-edge"})


if __name__ == "__main__":
    unittest.main()
