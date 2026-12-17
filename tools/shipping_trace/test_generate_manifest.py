"""Offline release-manifest resolution over synthetic PIEs and an injected objdump."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

from fixture import manifest
import generate_manifest as gm
import record
from rsp import Refused
import symbols

CODE = 0x1000  # first executable vaddr, so manifest offsets are vaddr - 0x1000
OBJDUMP = "/usr/bin/objdump"
LINUX = sys.platform.startswith("linux")
MEMFD = LINUX and hasattr(os, "memfd_create") and hasattr(os, "MFD_ALLOW_SEALING")


def scratch_seal(data):
    """A writable, unsealed stand-in for `gm.sealed`, deleted on close. Only where the
    kernel has no memfd sealing, and to show what sealing prevents."""
    fd, path = tempfile.mkstemp(prefix="arx-seal-")
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    if os.name == "nt":
        os.close(fd)
        return os.open(path, os.O_RDWR | os.O_BINARY | os.O_TEMPORARY)
    os.unlink(path)
    return fd


# Ubuntu CI resolves every case through real kernel-sealed descriptors.
SEAL = gm.sealed if MEMFD else scratch_seal


def mov(nr):
    return b"\xb8" + nr.to_bytes(4, "little"), f"mov    ${hex(nr)},%eax"


SYSCALL = (b"\x0f\x05", "syscall")
XOR_EDI = (b"\x31\xff", "xor    %edi,%edi")
MOV_RAX = (b"\x48\x89\xf8", "mov    %rdi,%rax")
CALL = (b"\xe8\x00\x00\x00\x00", "call   1234 <x>")
RET = (b"\xc3", "ret")
# musl 1.2.5 src/thread/x86_64/clone.s: no `.size`, eax cleared then 56 loaded into al,
# and a second syscall (SYS_exit) after the thread function returns.
CLONE = [(b"\x31\xc0", "xor    %eax,%eax"), (b"\xb0\x38", "mov    $0x38,%al"),
         (b"\x49\x89\xfb", "mov    %rdi,%r11"), (b"\x48\x89\xd7", "mov    %rdx,%rdi"),
         (b"\x4c\x89\xc2", "mov    %r8,%rdx"), (b"\x4d\x89\xc8", "mov    %r9,%r8"),
         (b"\x4c\x8b\x54\x24\x08", "mov    0x8(%rsp),%r10"), (b"\x4d\x89\xd9", "mov    %r11,%r9"),
         (b"\x48\x83\xe6\xf0", "and    $0xfffffffffffffff0,%rsi"), (b"\x48\x83\xee\x08", "sub    $0x8,%rsi"),
         (b"\x48\x89\x0e", "mov    %rcx,(%rsi)"), SYSCALL, (b"\x85\xc0", "test   %eax,%eax"),
         (b"\x75\x0f", lambda start: f"jne    {start + 56:x} <__clone+0x38>"),
         (b"\x31\xed", "xor    %ebp,%ebp"), (b"\x5f", "pop    %rdi"), (b"\x41\xff\xd1", "call   *%r9"),
         (b"\x89\xc7", "mov    %eax,%edi"), (b"\x31\xc0", "xor    %eax,%eax"), (b"\xb0\x3c", "mov    $0x3c,%al"),
         SYSCALL, (b"\xf4", "hlt"), RET]
CLONE_SITE, CLONE_EXIT = 37, 55  # return offsets of the two syscalls within __clone
# musl 1.2.5 src/thread/x86_64/__unmapself.s: no `.size`; munmap, then SYS_exit(0).
UNMAPSELF = [mov(11), SYSCALL, (b"\x48\x31\xff", "xor    %rdi,%rdi"), mov(60), SYSCALL]
# A call straight onto the syscall skips the 56 load: the call target is a join.
CALL_OVER = [mov(60), (b"\xe8\x05\x00\x00\x00", lambda start: f"call   {start + 15:x} <__clone+0xf>"),
             mov(56), SYSCALL, RET]
# pthread_exit's `for (;;) __syscall(SYS_exit, 0);` loop: the back edge joins at the xor.
PTHREAD_EXIT = [CALL, XOR_EDI, mov(60), SYSCALL,
                (b"\xeb\xf5", lambda start: f"jmp    {start + 5:x} <pthread_exit+0x5>")]


class Synth:
    """A static PIE: R segment at 0, RX `.text` at 0x1000, then `.symtab`, `.strtab`, `.shstrtab`."""

    def __init__(self):
        self.code = bytearray(0x1000)
        self.at = CODE
        self.functions = []
        self.listing = {}

    def func(self, name, *instructions, sized=True):
        start = self.at
        lines = []
        for raw, text in instructions:
            self.code[self.at - CODE:self.at - CODE + len(raw)] = raw
            lines.append((self.at, text(start) if callable(text) else text))
            self.at += len(raw)
        self.functions.append((name, start, self.at - start if sized else 0))
        self.listing[start] = lines
        self.at = (self.at + 15) & ~15
        return start

    def gap(self, size):
        self.at += size

    def build(self):
        strtab = bytearray(b"\0")
        symtab = bytearray(24)
        for name, value, size in self.functions:
            symtab += struct.pack("<IBBHQQ", len(strtab), 0x12, 0, 1, value, size)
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


def arxd_image(clone=CLONE, unmapself_last=False, gap=0):
    s = Synth()
    s.func(legacy("arxcovo_trace_handoff"), (b"\x90", "nop"), RET)
    s.func(legacy("arxcovo_trace_closed"), (b"\x90", "nop"), RET)
    s.func("_RNvNtNtCs1234_4arxd7service12trace_marker24arxcovo_trace_registered", RET)
    s.func(legacy("arxcovo_trace_p3"), RET)
    s.func("__clone", *clone, sized=False)
    s.gap(gap)
    if not unmapself_last:
        s.func("__unmapself", *UNMAPSELF, sized=False)
    s.func("pthread_exit", *PTHREAD_EXIT)
    s.func("__syscall_cp_asm", MOV_RAX, SYSCALL, RET)
    s.func(legacy("setxattr", "6rustix2fs"), mov(188), SYSCALL, RET)
    s.func(legacy("fsetxattr", "6rustix2fs"), mov(190), SYSCALL, RET)
    # The B1 child's first exec still runs the arxd image.
    for name, nr in (("capget", 125), ("capset", 126), ("seccomp", 317), ("clone3", 435),
                     ("execveat", 322)):
        s.func(name, mov(nr), SYSCALL, RET)
    if unmapself_last:
        s.func("__unmapself", *UNMAPSELF, sized=False)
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
                   "3": entry("__syscall_cp_asm", "all"),
                   "188": [{"rust": "setxattr", "select": "nr"}],
                   "190": [{"rust": "fsetxattr", "select": "nr"}]},
        "child": {"322": entry("execveat")},
        "b1": {n: entry(s) for n, s in (("116", "setgroups"), ("117", "setresuid"), ("119", "setresgid"),
                                        ("126", "capset"), ("157", "prctl"), ("322", "execveat"))},
        "actor": {}}}


def make_base(images):
    base = manifest()
    for key in gm.RESOLVED:
        del base[key]
    base["operands"] = {k: base["operands"][k] for k in gm.KERNEL_OPERANDS}
    for name, data in images.items():
        base["files"][name]["size"] = len(data)
        base["pins"][name] = record.digest(data)
    base["pins"]["launch_closure"] = record.closure(base["pins"]["arxcovo_b1"], base["pins"]["arxd"])
    return base


class Objdump:
    """Answers from the synthetic listings, for the image held by the one inherited fd."""

    def __init__(self, arxd, b1, mutate=None, hook=None):
        self.listings = {arxd.build(): arxd.listing, b1.build(): b1.listing}
        self.mutate = mutate
        self.hook = hook
        self.calls = []
        self.seen = {}  # fd -> listing, from the bytes it held on first use

    def __call__(self, argv, fds):
        self.calls.append((argv, fds))
        assert argv[1:6] == ["-d", "-w", "--no-show-raw-insn", "-M", "att"], argv
        assert len(fds) == 1 and argv[-1] == f"/proc/self/fd/{fds[0]}", (argv, fds)
        if fds[0] not in self.seen:
            self.seen[fds[0]] = self.listings[gm.contents(fds[0], gm.ELF_LIMIT)]
        if self.hook:
            self.hook(argv, fds)
        start = int(re.fullmatch("--start-address=0x([0-9a-f]+)", argv[6]).group(1), 16)
        lines = list(self.seen[fds[0]][start])
        if self.mutate:
            lines = self.mutate(start, lines)
        body = "".join(f"    {a:x}:\t{t}\n" for a, t in lines)
        return f"\n{argv[-1]}:     file format elf64-x86-64\n\n\nDisassembly of section .text:\n\n" \
               f"{start:016x} <f>:\n{body}"


def offsets(image):
    return {name: value - CODE for name, value, _ in image.functions}


class Generate(unittest.TestCase):
    """The resolution core, on every host. Only the bytes passed in are ever used."""

    def setUp(self):
        self.arxd, self.b1 = arxd_image(), b1_image()

    def generate(self, base_edit=None, plan_edit=None, arxd=None, runner=None, seal=SEAL):
        images = {"arxd": arxd or self.arxd.build(), "arxcovo_b1": self.b1.build()}
        base, p = make_base(images), plan()
        if base_edit:
            base_edit(base)
        if plan_edit:
            plan_edit(p)
        return gm.generate(base, p, images, OBJDUMP, runner or Objdump(self.arxd, self.b1), seal)

    def refused(self, reason, **kwargs):
        with self.assertRaisesRegex(Refused, reason):
            self.generate(**kwargs)

    def test_resolves_markers_sites_operands_and_bound(self):
        m = symbols.validate(self.generate())
        functions = offsets(self.arxd)
        self.assertEqual(m["markers"], {
            "handoff": functions[legacy("arxcovo_trace_handoff")],
            "closed": functions[legacy("arxcovo_trace_closed")],
            "registered": functions["_RNvNtNtCs1234_4arxd7service12trace_marker24arxcovo_trace_registered"],
            "p3": functions[legacy("arxcovo_trace_p3")]})
        # Only __clone's own clone syscall: never its second (SYS_exit) syscall.
        clone = functions["__clone"] + CLONE_SITE
        for role in ("main", "ordinary", "worker"):
            self.assertEqual(m["sites"][role]["56"], [clone])
        # __unmapself's SYS_exit (never its munmap) and the pthread_exit loop.
        unmap = functions["__unmapself"] + 17
        exit_ = functions["pthread_exit"] + 14
        self.assertEqual(m["sites"]["worker"]["60"], [unmap, exit_])
        self.assertEqual(m["sites"]["worker"]["3"], [functions["__syscall_cp_asm"] + 5])
        for role in ("ordinary", "worker"):
            self.assertEqual(m["sites"][role]["188"], [functions[legacy("setxattr", "6rustix2fs")] + 7])
            self.assertEqual(m["sites"][role]["190"], [functions[legacy("fsetxattr", "6rustix2fs")] + 7])
        self.assertEqual(m["sites"]["b1"]["157"], [offsets(self.b1)["prctl"] + 7])
        self.assertEqual(m["worker_births"], {"min": 0, "max": 64})
        self.assertEqual(m["operands"]["policy_generation"], ["r9", 0])
        self.assertEqual(m["operands"]["capset_copy"], manifest()["operands"]["capset_copy"])

    def test_thread_births_only_at_clone(self):
        for role in ("main", "ordinary", "worker"):
            for bad in (entry("__syscall_cp_asm", "all"), entry("__clone", "all"),
                        entry("__clone") + entry("__syscall_cp_asm", "all"),
                        [{"rust": "clone", "select": "nr"}]):
                with self.subTest(role=role, bad=bad):
                    def edit(p, role=role, bad=bad):
                        p["sites"][role]["56"] = bad
                    self.refused("thread birth outside __clone", plan_edit=edit)

    def test_musl_accumulator_shapes_fail_closed(self):
        # `inc %eax` after the known load: the clone site is no longer provable.
        clone = list(CLONE)
        clone.insert(2, (b"\xff\xc0", "inc    %eax"))
        self.arxd = arxd_image(clone)
        self.refused("no reviewed syscall", arxd=self.arxd.build())
        # Without the xor, `mov $0x38,%al` leaves the upper bits unknown.
        self.arxd = arxd_image(CLONE[1:])
        self.refused("no reviewed syscall", arxd=self.arxd.build())
        # An instruction outside the proven non-writers (here xlat, which writes al).
        for xlat in ((b"\xd7", "xlat   %ds:(%rbx)"), (b"\xd7", "xlatb")):
            clone = list(CLONE)
            clone.insert(2, xlat)
            self.arxd = arxd_image(clone)
            self.refused("no reviewed syscall", arxd=self.arxd.build())
        # 60 loaded, then a direct call onto the syscall over `mov $56,%eax`.
        self.arxd = arxd_image(CALL_OVER)
        self.refused("no reviewed syscall", arxd=self.arxd.build())
        # An indirect jump anywhere in a reviewed symbol makes the state unprovable.
        clone = list(CLONE)
        clone.insert(13, (b"\xff\xe0", "jmp    *%rax"))
        self.arxd = arxd_image(clone)
        self.refused("indirect jump", arxd=self.arxd.build())

    def test_assembly_symbols_need_a_provable_bound(self):
        self.arxd = arxd_image(unmapself_last=True)
        self.refused("unbounded assembly symbol", arxd=self.arxd.build())
        image = arxd_image()
        name, value, size = next(f for f in image.functions if f[0] == "__clone")
        image.functions.append(("outer", value - 8, 0x100))
        self.arxd = image
        self.refused("ambiguous assembly symbol", arxd=image.build())
        # The next symbol exists but is further than ASM_LIMIT away.
        self.arxd = arxd_image(gap=gm.ASM_LIMIT)
        self.refused("unbounded assembly symbol", arxd=self.arxd.build())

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
                self.refused("plan symbol missing or ambiguous", arxd=image.build())

    def test_listing_must_match_the_image(self):
        def fake_syscall(start, lines):
            return [(a, "syscall" if t.startswith("mov") else t) for a, t in lines]

        def outside(start, lines):
            return lines + [(start + 0x400, "syscall")]

        for mutate, reason in ((fake_syscall, "syscall bytes"), (outside, "objdump listing order"),
                               (lambda start, lines: [], "objdump listing")):
            with self.subTest(reason=reason):
                self.refused(reason, runner=Objdump(self.arxd, self.b1, mutate=mutate))

    def test_tools_read_only_the_sealed_descriptor(self):
        runner = Objdump(self.arxd, self.b1)
        self.generate(runner=runner)
        fds = {fds[0] for _, fds in runner.calls}
        self.assertEqual(len(fds), 2)  # one descriptor per image, every call
        for fd in fds:  # closed afterwards
            with self.assertRaises(OSError):
                os.fstat(fd)

        # Without a seal, a lasting change is still caught; a transient one would not be,
        # which is why the release path uses the kernel seal.
        def tamper(argv, fds):
            os.lseek(fds[0], 0x1800, os.SEEK_SET)
            os.write(fds[0], b"\xcc")
        self.refused("sealed image changed", runner=Objdump(self.arxd, self.b1, hook=tamper),
                     seal=scratch_seal)

    @unittest.skipUnless(MEMFD, "Linux memfd sealing")
    def test_kernel_seal_refuses_every_change(self):
        import fcntl
        seen = []

        def tamper(argv, fds):
            fd = fds[0]
            self.assertEqual(fcntl.fcntl(fd, gm.F_GET_SEALS) & 0xf, gm.SEALS)
            with self.assertRaises(PermissionError):
                os.write(fd, b"\xcc")
            with self.assertRaises(PermissionError):
                os.ftruncate(fd, 64)
            with self.assertRaises(PermissionError):
                os.ftruncate(fd, 1 << 24)
            try:  # a fresh writable open of the same file refuses, or its writes do
                other = open(argv[-1], "r+b", buffering=0)
            except PermissionError:
                pass
            else:
                with other, self.assertRaises(PermissionError):
                    other.write(b"\xcc")
            with self.assertRaises(PermissionError):
                fcntl.fcntl(fd, gm.F_ADD_SEALS, 0)  # F_SEAL_SEAL: no seal can be removed or added
            seen.append(fd)
        m = self.generate(runner=Objdump(self.arxd, self.b1, hook=tamper))
        self.assertTrue(seen)
        self.assertEqual(m["sites"]["worker"]["56"], [offsets(self.arxd)["__clone"] + CLONE_SITE])

    @unittest.skipIf(MEMFD, "hosts without memfd sealing")
    def test_no_seal_refuses(self):
        with self.assertRaisesRegex(Refused, "sealed memory file unavailable"):
            gm.sealed(b"\x7fELF")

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
                (lambda p: p["sites"]["main"]["125"][0].update(select="any"), "plan site entry"),
                (lambda p: p["sites"]["main"]["125"][0].update(rust="capget"), "plan site entry"),
                (lambda p: p["sites"]["main"].update({"0125": entry("capget")}), "plan site list"),
                (lambda p: p["sites"]["main"].update({"125": entry("absent")}), "plan symbol missing"),
                (lambda p: p["sites"]["main"].update({"125": entry("capset")}), "no reviewed syscall")):
            with self.subTest(reason=reason):
                self.refused(reason, plan_edit=edit)
        # A bound of zero births needs no worker sites at all.
        def zero(p):
            p["worker_births"] = {"min": 0, "max": 0}
            p["sites"]["worker"] = {"188": p["sites"]["worker"]["188"]}
        self.assertEqual(self.generate(plan_edit=zero)["worker_births"], {"min": 0, "max": 0})

    def test_base_and_release_pins_fail_closed(self):
        for edit, reason in (
                (lambda b: b.update(markers={}), "resolves user sites"),
                (lambda b: b.update(worker_births={"min": 0, "max": 1}), "resolves user sites"),
                (lambda b: b["operands"].update(actor_pid=["di", 0]), "manifest field"),
                (lambda b: b["pins"].update(arxd="ab" * 32), "does not match its pin"),
                (lambda b: b["files"]["arxcovo_b1"].update(size=64), "does not match its pin"),
                (lambda b: b.update(provenance="ci_fixture"), "provenance")):
            with self.subTest(reason=reason):
                self.refused(reason, base_edit=edit)

    def test_stripped_or_non_pie_release(self):
        data = bytearray(self.arxd.build())
        shoff = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, shoff + 2 * 64 + 4, 1)  # .symtab becomes PROGBITS
        self.refused(".symtab", arxd=bytes(data))
        data = bytearray(self.arxd.build())
        struct.pack_into("<H", data, 16, 2)  # ET_EXEC
        self.refused("release PIE profile", arxd=bytes(data))


class Tool(unittest.TestCase):
    """objdump output is capped while it is collected."""

    def run_tool(self, code, limit, fds=()):
        return gm.run_objdump([sys.executable, "-I", "-c", code], fds, limit)

    def test_output_bound_and_status(self):
        self.assertEqual(self.run_tool("print('ok')", 100).strip(), "ok")
        with self.assertRaisesRegex(Refused, "objdump listing bound"):
            self.run_tool("import sys\nfor _ in range(64): sys.stdout.write('x' * 65536)", 100000)
        with self.assertRaisesRegex(Refused, "objdump failed"):
            self.run_tool("raise SystemExit(3)", 100)

    @unittest.skipUnless(MEMFD, "Linux memfd sealing")
    def test_tool_inherits_the_sealed_descriptor(self):
        fd = gm.sealed(b"sealed-image")
        try:
            code = f"import sys; sys.stdout.write(open('/proc/self/fd/{fd}', 'rb').read().decode())"
            self.assertEqual(self.run_tool(code, 100, (fd,)), "sealed-image")
        finally:
            os.close(fd)


class Parsing(unittest.TestCase):
    def states(self, *texts):
        listing = [(i * 8, t) for i, t in enumerate(texts)]
        return gm.accumulators(listing, 0, 8 * len(texts))[0]

    def test_accumulator_tracking(self):
        self.assertEqual(self.states("xor    %eax,%eax", "mov    $0x38,%al", "syscall")[-1], 56)
        self.assertEqual(self.states("xorl   %eax,%eax", "movb   $0x38,%al", "syscall")[-1], 56)
        self.assertEqual(self.states("movl   $0x3c,%eax", "syscall")[-1], 60)
        self.assertEqual(self.states("mov    $0xbc,%eax", "mov    %rsi,%rdi", "test   %eax,%eax",
                                     "push   %rax", "syscall")[-1], 188)
        for clobber in ("inc    %eax", "dec    %eax", "add    $0x1,%eax", "sub    $0x1,%eax",
                        "lea    0x1(%rax),%rax", "pop    %rax", "xchg   %eax,%edx", "call   *%r9",
                        "cltq", "setne  %al", "mov    %edi,%eax", "cmove  %edx,%eax",
                        "movabs $0x38,%rax", "lock cmpxchg %ecx,(%rdx)", "xlat   %ds:(%rbx)",
                        "xlatb", "inc    %ecx", "shl    $0x1,%ecx", "bswap  %ecx", "cpuid",
                        "jmp    *%rax", "ret", "hlt", "movd   %xmm0,%ecx", "cmove  %edx,%ecx"):
            with self.subTest(clobber=clobber):
                self.assertIsNone(self.states("mov    $0x38,%eax", clobber, "syscall")[-1])
        # Only proven non-writers keep the value (musl __clone's own shapes among them).
        kept = ("mov    %rdi,%r11", "mov    0x8(%rsp),%r10", "and    $0xfffffffffffffff0,%rsi",
                "sub    $0x8,%rsi", "mov    %rcx,(%rsi)", "lea    0x8(%rsp,%rax,8),%rdx",
                "movzbl %al,%edi", "nopw   0x0(%rax,%rax,1)", "endbr64", "test   %eax,%eax",
                "cmp    $0x1,%rdi", "push   %rax", "pop    %rdi", "jne    1000 <g>",
                "mov    %fs:0x28,%rcx")
        self.assertEqual(self.states("mov    $0x38,%eax", *kept, "syscall")[-1], 56)
        # A direct call onto the syscall is a join, like a branch target.
        listing = [(0, "mov    $0x3c,%eax"), (5, "call   f <f+0xf>"), (10, "mov    $0x38,%eax"),
                   (15, "syscall")]
        self.assertIsNone(gm.accumulators(listing, 0, 17)[0][-1])
        # A branch target inside the range is a join: its state is unknown.
        listing = [(0, "mov    $0x38,%eax"), (5, "je     c <f+0xc>"), (7, "mov    $0x3c,%eax"),
                   (12, "syscall")]
        self.assertIsNone(gm.accumulators(listing, 0, 14)[0][-1])
        self.assertTrue(gm.accumulators([(0, "jmp    *%rax"), (2, "syscall")], 0, 4)[2])

    def test_rust_identifier_matching(self):
        pattern = gm.rust_ident("arxcovo_trace_p3")
        self.assertTrue(pattern.search(legacy("arxcovo_trace_p3")))
        self.assertTrue(pattern.search("_RNvNtCs1_4arxd12trace_marker16arxcovo_trace_p3"))
        self.assertFalse(pattern.search("_ZN4arxd116arxcovo_trace_p3E"))
        self.assertFalse(pattern.search(legacy("arxcovo_trace_p30")))


@unittest.skipIf(LINUX, "Linux hosts run the CLI")
class OtherHost(unittest.TestCase):
    def test_cli_needs_linux(self):
        root = Path(os.path.abspath(os.sep))
        args = [x for n in ("base", "plan", "arxd", "arxcovo-b1", "objdump", "output")
                for x in ("--" + n, str(root / n))]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(gm.main(args, None), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(json.loads(err.getvalue())["reason"], "Linux host required")


@unittest.skipUnless(LINUX, "the CLI reads through no-follow walks into sealed memfds")
class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name).resolve()
        self.arxd, self.b1 = arxd_image(), b1_image()

    def tearDown(self):
        self.tmp.cleanup()

    def inputs(self):
        images = {"arxd": self.arxd.build(), "arxcovo_b1": self.b1.build()}
        for name, data in images.items():
            (self.dir / name).write_bytes(data)
        (self.dir / "base.json").write_text(json.dumps(make_base(images)))
        (self.dir / "plan.json").write_text(json.dumps(plan()))
        return ["--base", str(self.dir / "base.json"), "--plan", str(self.dir / "plan.json"),
                "--arxd", str(self.dir / "arxd"), "--arxcovo-b1", str(self.dir / "arxcovo_b1"),
                "--objdump", OBJDUMP, "--output", str(self.dir / "manifest.json")]

    def generate(self, args, runner=None):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = gm.main(args, runner or Objdump(self.arxd, self.b1))
        return code, out.getvalue(), err.getvalue()

    def refused(self, args, reason=None):
        code, out, err = self.generate(args)
        self.assertEqual((code, out), (1, ""))
        if reason:
            self.assertIn(reason, json.loads(err)["reason"])
        self.assertFalse((self.dir / "manifest.json").exists())

    def test_private_exclusive_output_from_pinned_snapshot(self):
        args = self.inputs()
        original = (self.dir / "arxd").read_bytes()

        def swap(argv, fds):
            # The caller's path changes while objdump runs; only the sealed copy is used.
            self.assertEqual(argv[-1], f"/proc/self/fd/{fds[0]}")
            (self.dir / "arxd").write_bytes(b"\x7fELF" + bytes(len(original) - 4))
        code, out, err = self.generate(args, Objdump(self.arxd, self.b1, hook=swap))
        self.assertEqual(code, 0, err)
        path = self.dir / "manifest.json"
        raw = path.read_bytes()
        self.assertEqual(json.loads(out), dict(status="generated", manifest_sha256=record.digest(raw)))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        m = json.loads(raw)
        self.assertEqual(m["pins"]["arxd"], record.digest(original))
        # Never replaced.
        self.assertEqual(self.generate(self.inputs())[0], 1)
        self.assertEqual(path.read_bytes(), raw)

    def test_oversized_inputs(self):
        args = self.inputs()
        with open(self.dir / "arxd", "ab") as f:
            f.write(b"x")
        self.refused(args, "input size")
        args = self.inputs()
        (self.dir / "plan.json").write_text(json.dumps(plan()) + " " * gm.JSON_LIMIT)
        self.refused(args, "input size")

    def test_links_and_traversal_refuse(self):
        args = self.inputs()
        (self.dir / "real").mkdir()
        (self.dir / "real" / "arxd").write_bytes((self.dir / "arxd").read_bytes())
        (self.dir / "alias").symlink_to(self.dir / "real")
        args[args.index("--arxd") + 1] = str(self.dir / "alias" / "arxd")
        self.refused(args)
        args = self.inputs()
        (self.dir / "plan-link.json").symlink_to(self.dir / "plan.json")
        args[args.index("--plan") + 1] = str(self.dir / "plan-link.json")
        self.refused(args)
        args = self.inputs()
        args[args.index("--base") + 1] = str(self.dir / "real" / ".." / "base.json")
        self.refused(args, "absolute paths required")
        args = self.inputs()
        args[args.index("--output") + 1] = "manifest.json"
        self.refused(args, "absolute paths required")
        # The output parent must be owner-private and reached without links.
        args = self.inputs()
        args[args.index("--output") + 1] = str(self.dir / "alias" / "manifest.json")
        self.refused(args)
        self.assertFalse((self.dir / "real" / "manifest.json").exists())
        (self.dir / "open").mkdir(mode=0o755)
        (self.dir / "open").chmod(0o755)
        args = self.inputs()
        args[args.index("--output") + 1] = str(self.dir / "open" / "manifest.json")
        self.refused(args, "directory privacy")
        args = self.inputs()
        (self.dir / "target").write_bytes(b"")
        (self.dir / "manifest.json").symlink_to(self.dir / "target")
        code, _, _ = self.generate(args)
        self.assertEqual(code, 1)
        self.assertEqual((self.dir / "target").read_bytes(), b"")
        self.assertTrue((self.dir / "manifest.json").is_symlink())

    def test_arguments(self):
        self.refused(["--base"], "invalid arguments")


if __name__ == "__main__":
    unittest.main()
