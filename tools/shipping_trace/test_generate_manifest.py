"""Offline release-manifest resolution over synthetic PIEs and an injected objdump."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import struct
import tempfile
import unittest

from fixture import manifest
import generate_manifest as gm
import record
from rsp import Refused
import symbols

CODE = 0x1000  # first executable vaddr, so manifest offsets are vaddr - 0x1000


def mov(nr):
    return b"\xb8" + nr.to_bytes(4, "little"), f"mov    ${hex(nr)},%eax"


SYSCALL = (b"\x0f\x05", "syscall")
XOR_EDI = (b"\x31\xff", "xor    %edi,%edi")
MOV_RAX = (b"\x48\x89\xf8", "mov    %rdi,%rax")
CALL = (b"\xe8\x00\x00\x00\x00", "call   1234 <x>")
RET = (b"\xc3", "ret")


class Synth:
    """A static PIE: R segment at 0, RX code at 0x1000, then `.symtab`, `.strtab`, `.shstrtab`."""

    def __init__(self):
        self.code = bytearray(0x1000)
        self.at = CODE
        self.functions = []
        self.listing = {}

    def func(self, name, *instructions, size=None):
        start = self.at
        lines = []
        for raw, text in instructions:
            self.code[self.at - CODE:self.at - CODE + len(raw)] = raw
            lines.append((self.at, text))
            self.at += len(raw)
        self.functions.append((name, start, size or self.at - start))
        self.listing[start] = lines
        self.at = (self.at + 15) & ~15
        return start

    def build(self):
        strtab = bytearray(b"\0")
        symtab = bytearray(24)
        for name, value, size in self.functions:
            symtab += struct.pack("<IBBHQQ", len(strtab), 0x12, 0, 2, value, size)
            strtab += name.encode() + b"\0"
        shstr = b"\0.symtab\0.strtab\0.shstrtab\0.text\0"
        data = bytearray(0x1000) + self.code
        sym_off = len(data)
        data += symtab
        str_off = len(data)
        data += strtab
        sh_off_str = len(data)
        data += shstr
        while len(data) % 8:
            data += b"\0"
        shoff = len(data)
        headers = [bytes(64),
                   struct.pack("<IIQQQQIIQQ", 27, 1, 6, CODE, CODE, 0x1000, 0, 0, 16, 0),
                   struct.pack("<IIQQQQIIQQ", 1, 2, 0, 0, sym_off, len(symtab), 3, 1, 8, 24),
                   struct.pack("<IIQQQQIIQQ", 9, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
                   struct.pack("<IIQQQQIIQQ", 17, 3, 0, 0, sh_off_str, len(shstr), 0, 0, 1, 0)]
        data += b"".join(headers)
        struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, b"\x7fELF\x02\x01\x01", 3, 62, 1, CODE,
                         64, shoff, 0, 64, 56, 2, 64, len(headers), 4)
        struct.pack_into("<II6Q", data, 64, 1, 4, 0, 0, 0, 0x1000, 0x1000, 0x1000)
        struct.pack_into("<II6Q", data, 120, 1, 5, 0x1000, CODE, CODE, 0x1000, 0x1000, 0x1000)
        return bytes(data)


def legacy(name, path="4arxd7service12trace_marker"):
    return f"_ZN{path}{len(name)}{name}17h0123456789abcdefE"


def arxd_image():
    s = Synth()
    s.func(legacy("arxcovo_trace_handoff"), (b"\x90", "nop"), RET)
    s.func(legacy("arxcovo_trace_closed"), (b"\x90", "nop"), RET)
    s.func("_RNvNtNtCs1234_4arxd7service12trace_marker24arxcovo_trace_registered", RET)
    s.func(legacy("arxcovo_trace_p3"), RET)
    s.func("__clone", MOV_RAX, mov(56), SYSCALL, RET)
    # musl x86_64 `__unmapself`: munmap(2), then SYS_exit(0).
    s.func("__unmapself", mov(11), SYSCALL, XOR_EDI, mov(60), SYSCALL)
    s.func("pthread_exit", CALL, XOR_EDI, mov(60), SYSCALL, RET)
    s.func("__syscall_cp_asm", MOV_RAX, SYSCALL, RET)
    s.func(legacy("setxattr", "6rustix2fs"), mov(188), SYSCALL, RET)
    s.func(legacy("fsetxattr", "6rustix2fs"), mov(190), SYSCALL, RET)
    # The B1 child's first exec still runs the arxd image.
    for name, nr in (("capget", 125), ("capset", 126), ("seccomp", 317), ("clone3", 435),
                     ("execveat", 322)):
        s.func(name, mov(nr), SYSCALL, RET)
    return s


def b1_image():
    s = Synth()
    for name, nr in (("setgroups", 116), ("setresuid", 117), ("setresgid", 119), ("capset", 126),
                     ("prctl", 157), ("execveat", 322)):
        s.func(name, mov(nr), SYSCALL, RET)
    return s


def entry(symbol, select="nr"):
    return [{"symbol": symbol, "select": select}]


def plan():
    return {"version": 1, "worker_births": {"min": 0, "max": 64}, "sites": {
        "main": {"56": entry("__clone"), "125": entry("capget"), "126": entry("capset"),
                 "317": entry("seccomp"), "435": entry("clone3")},
        "ordinary": {"56": entry("__clone"), "125": entry("capget"), "126": entry("capset"),
                     "188": [{"rust": "setxattr", "select": "nr"}],
                     "190": [{"rust": "fsetxattr", "select": "nr"}]},
        "worker": {"56": entry("__clone"), "60": entry("__unmapself") + entry("pthread_exit"),
                   "188": [{"rust": "setxattr", "select": "nr"}],
                   "190": [{"rust": "fsetxattr", "select": "nr"}]},
        "child": {"322": entry("execveat")},
        "b1": {n: entry(s) for n, s in (("116", "setgroups"), ("117", "setresuid"), ("119", "setresgid"),
                                        ("126", "capset"), ("157", "prctl"), ("322", "execveat"))},
        "actor": {}}}


class Objdump:
    def __init__(self, arxd, b1, mutate=None):
        self.listings = {"arxd": arxd.listing, "arxcovo_b1": b1.listing}
        self.mutate = mutate
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        assert argv[1:6] == ["-d", "-w", "--no-show-raw-insn", "-M", "att"], argv
        start = int(re.fullmatch("--start-address=0x([0-9a-f]+)", argv[6]).group(1), 16)
        lines = list(self.listings[Path(argv[-1]).name][start])
        if self.mutate:
            lines = self.mutate(start, lines)
        body = "".join(f"    {a:x}:\t{t}\n" for a, t in lines)
        return f"\n{argv[-1]}:     file format elf64-x86-64\n\n\nDisassembly of section .text:\n\n" \
               f"{start:016x} <f>:\n{body}"


class Generate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name).resolve()
        self.arxd, self.b1 = arxd_image(), b1_image()

    def tearDown(self):
        self.tmp.cleanup()

    def inputs(self, arxd=None, b1=None, base_edit=None, plan_edit=None):
        files = {}
        for name, data in (("arxd", arxd or self.arxd.build()), ("arxcovo_b1", b1 or self.b1.build())):
            (self.dir / name).write_bytes(data)
            files[name] = data
        base = manifest()
        for key in gm.RESOLVED:
            del base[key]
        base["operands"] = {k: base["operands"][k] for k in gm.KERNEL_OPERANDS}
        for name, data in files.items():
            base["files"][name]["size"] = len(data)
            base["pins"][name] = record.digest(data)
        base["pins"]["launch_closure"] = record.closure(base["pins"]["arxcovo_b1"], base["pins"]["arxd"])
        p = plan()
        if base_edit:
            base_edit(base)
        if plan_edit:
            plan_edit(p)
        (self.dir / "base.json").write_text(json.dumps(base))
        (self.dir / "plan.json").write_text(json.dumps(p))
        return ["--base", str(self.dir / "base.json"), "--plan", str(self.dir / "plan.json"),
                "--arxd", str(self.dir / "arxd"), "--arxcovo-b1", str(self.dir / "arxcovo_b1"),
                "--objdump", str(self.dir / "objdump"), "--output", str(self.dir / "manifest.json")]

    def generate(self, args, runner=None):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = gm.main(args, runner or Objdump(self.arxd, self.b1))
        return code, out.getvalue(), err.getvalue()

    def refused(self, reason, args=None, runner=None):
        code, out, err = self.generate(args or self.inputs(), runner)
        self.assertEqual((code, out), (1, ""))
        self.assertIn(reason, json.loads(err)["reason"])
        self.assertFalse((self.dir / "manifest.json").exists())

    def test_resolves_markers_sites_operands_and_bound(self):
        code, out, err = self.generate(self.inputs())
        self.assertEqual(code, 0, err)
        raw = (self.dir / "manifest.json").read_bytes()
        self.assertEqual(json.loads(out), dict(status="generated", manifest_sha256=record.digest(raw)))
        m = symbols.validate(json.loads(raw, object_pairs_hook=symbols.unique))
        functions = {name: value - CODE for name, value, _ in self.arxd.functions}
        self.assertEqual(m["markers"], {
            "handoff": functions[legacy("arxcovo_trace_handoff")],
            "closed": functions[legacy("arxcovo_trace_closed")],
            "registered": functions["_RNvNtNtCs1234_4arxd7service12trace_marker24arxcovo_trace_registered"],
            "p3": functions[legacy("arxcovo_trace_p3")]})
        # Each site is the saved return IP: the syscall instruction plus two.
        clone = functions["__clone"] + 3 + 5 + 2
        self.assertEqual(m["sites"]["main"]["56"], [clone])
        self.assertEqual(m["sites"]["worker"]["56"], [clone])
        # `__unmapself`: only the SYS_exit, never the munmap; and pthread_exit's loop.
        unmap = functions["__unmapself"] + 5 + 2 + 2 + 5 + 2
        exit_ = functions["pthread_exit"] + 5 + 2 + 5 + 2
        self.assertEqual(m["sites"]["worker"]["60"], [unmap, exit_])
        for role in ("ordinary", "worker"):
            self.assertEqual(m["sites"][role]["188"], [functions[legacy("setxattr", "6rustix2fs")] + 7])
            self.assertEqual(m["sites"][role]["190"], [functions[legacy("fsetxattr", "6rustix2fs")] + 7])
        b1 = {name: value - CODE for name, value, _ in self.b1.functions}
        self.assertEqual(m["sites"]["b1"]["157"], [b1["prctl"] + 7])
        self.assertEqual(m["worker_births"], {"min": 0, "max": 64})
        self.assertEqual(m["operands"]["policy_generation"], ["r9", 0])
        self.assertEqual(m["operands"]["capset_copy"], manifest()["operands"]["capset_copy"])
        # Written once: a second run never replaces it.
        self.assertEqual(self.generate(self.inputs())[0], 1)
        self.assertEqual((self.dir / "manifest.json").read_bytes(), raw)

    def test_register_number_wrapper_needs_select_all(self):
        def edit(p):
            p["sites"]["ordinary"]["56"] = entry("__syscall_cp_asm")
        self.refused("no reviewed syscall", self.inputs(plan_edit=edit))

        def edit_all(p):
            p["sites"]["ordinary"]["56"] = entry("__syscall_cp_asm", "all")
        self.assertEqual(self.generate(self.inputs(plan_edit=edit_all))[0], 0)

    def test_marker_symbols_fail_closed(self):
        for change in ("missing", "duplicate", "prefix"):
            with self.subTest(change=change):
                image = arxd_image()
                if change == "missing":
                    image.functions = [f for f in image.functions if "trace_p3" not in f[0]]
                elif change == "duplicate":
                    name, value, size = image.functions[0]
                    image.functions.append((name.replace("0123", "4567"), value + 1, size))
                else:  # a longer identifier never matches by its suffix
                    image.functions = [(n.replace("16arxcovo_trace_p3", "17xarxcovo_trace_p3"), v, s)
                                       for n, v, s in image.functions]
                self.arxd = image
                self.refused("plan symbol missing or ambiguous", self.inputs(arxd=image.build()))
                (self.dir / "manifest.json").unlink(missing_ok=True)

    def test_listing_must_match_the_image(self):
        def fake_syscall(start, lines):
            return [(a, "syscall" if t.startswith("mov") else t) for a, t in lines]
        self.refused("syscall bytes", runner=Objdump(self.arxd, self.b1, mutate=fake_syscall))

        def outside(start, lines):
            return lines + [(start + 0x400, "syscall")]
        self.refused("objdump listing order", runner=Objdump(self.arxd, self.b1, mutate=outside))

        def empty(start, lines):
            return []
        self.refused("objdump listing", runner=Objdump(self.arxd, self.b1, mutate=empty))

        def failing(argv):
            raise OSError("objdump missing")
        self.refused("input, tool or output error", runner=failing)

    def test_plan_fails_closed(self):
        for edit, reason in (
                (lambda p: p["sites"]["worker"].pop("60"), "required reviewed site missing"),
                (lambda p: p["sites"]["main"].pop("317"), "required reviewed site missing"),
                (lambda p: p["sites"]["b1"].pop("322"), "required reviewed site missing"),
                (lambda p: [p["sites"][r].pop("188") for r in ("ordinary", "worker")], "listener ACL"),
                (lambda p: p["sites"]["main"].update({"188": entry("capget")}), "ACL write outside"),
                (lambda p: p["sites"]["actor"].update({"190": entry("capget")}), "ACL write outside"),
                (lambda p: p["sites"].pop("actor"), "manifest field"),
                (lambda p: p.update(version=2), "plan version"),
                (lambda p: p.update(worker_births={"min": 3, "max": 2}), "worker birth bound"),
                (lambda p: p.update(worker_births={"max": 2}), "manifest field"),
                (lambda p: p["sites"]["main"]["56"][0].update(select="any"), "plan site entry"),
                (lambda p: p["sites"]["main"]["56"][0].update(rust="clone"), "plan site entry"),
                (lambda p: p["sites"]["main"].update({"056": entry("__clone")}), "plan site list"),
                (lambda p: p["sites"]["main"].update({"56": entry("absent")}), "plan symbol missing"),
                (lambda p: p["sites"]["main"].update({"56": entry("capget")}), "no reviewed syscall")):
            with self.subTest(reason=reason):
                self.refused(reason, self.inputs(plan_edit=edit))
        # A bound of zero births needs no worker sites at all.
        def zero(p):
            p["worker_births"] = {"min": 0, "max": 0}
            p["sites"]["worker"] = {"188": p["sites"]["worker"]["188"]}
        self.assertEqual(self.generate(self.inputs(plan_edit=zero))[0], 0)

    def test_base_and_release_pins_fail_closed(self):
        for edit, reason in (
                (lambda b: b.update(markers={}), "resolves user sites"),
                (lambda b: b.update(worker_births={"min": 0, "max": 1}), "resolves user sites"),
                (lambda b: b["operands"].update(actor_pid=["di", 0]), "manifest field"),
                (lambda b: b["pins"].update(arxd="ab" * 32), "does not match its pin"),
                (lambda b: b["files"]["arxcovo_b1"].update(size=64), "does not match its pin"),
                (lambda b: b.update(provenance="ci_fixture"), "provenance")):
            with self.subTest(reason=reason):
                self.refused(reason, self.inputs(base_edit=edit))

    def test_stripped_or_non_pie_release(self):
        data = bytearray(self.arxd.build())
        shoff = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, shoff + 2 * 64 + 4, 1)  # .symtab becomes PROGBITS
        self.refused(".symtab", self.inputs(arxd=bytes(data)))
        data = bytearray(self.arxd.build())
        struct.pack_into("<H", data, 16, 2)  # ET_EXEC
        self.refused("release PIE profile", self.inputs(arxd=bytes(data)))

    def test_relative_paths_and_arguments(self):
        args = self.inputs()
        args[args.index("--output") + 1] = "manifest.json"
        self.refused("absolute paths required", args)
        self.refused("invalid arguments", ["--base"])


class Parsing(unittest.TestCase):
    def test_accumulator_stops_at_unknown_writes(self):
        listing = [(0, "mov    $0x3c,%eax"), (5, "mov    %rdi,%rax"), (8, "syscall")]
        self.assertIsNone(gm.accumulator(listing, 2))
        listing = [(0, "mov    $0x3c,%eax"), (5, "call   1 <f>"), (10, "syscall")]
        self.assertIsNone(gm.accumulator(listing, 2))
        listing = [(0, "xor    %eax,%eax"), (2, "syscall")]
        self.assertEqual(gm.accumulator(listing, 1), 0)
        listing = [(0, "mov    $0xbc,%eax"), (5, "mov    %rsi,%rdi"), (8, "syscall")]
        self.assertEqual(gm.accumulator(listing, 2), 188)

    def test_rust_identifier_matching(self):
        pattern = gm.rust_ident("arxcovo_trace_p3")
        self.assertTrue(pattern.search(legacy("arxcovo_trace_p3")))
        self.assertTrue(pattern.search("_RNvNtCs1_4arxd12trace_marker16arxcovo_trace_p3"))
        self.assertFalse(pattern.search("_ZN4arxd116arxcovo_trace_p3E"))
        self.assertFalse(pattern.search(legacy("arxcovo_trace_p30")))


if __name__ == "__main__":
    unittest.main()
