"""Real compiled x86_64 ELF fixture tests for verify_entry (Linux only).

Each test assembles ``fixtures/entry_fixture.S`` with the system ``cc`` (GNU
as and ld), audits the result with ``verify_entry.py`` running the system GNU
``objdump``, and checks the exit status and violation codes. No network, no
privileges, no guest. The passing fixture is also executed once to show a real
kernel loads the unrelocated static PIE and takes the refusal path.

Outside Linux x86_64, or without ``cc``/``objdump``, the suite skips. CI sets
``ARX_ENTRY_VERIFY_REQUIRE_ELF=1`` so a missing toolchain fails instead.
"""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
VERIFY = HERE / "verify_entry.py"
SOURCE = HERE / "fixtures" / "entry_fixture.S"
REQUIRE = os.environ.get("ARX_ENTRY_VERIFY_REQUIRE_ELF") == "1"
ENV = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
       "TMPDIR": os.environ.get("TMP") or os.environ.get("TMPDIR") or tempfile.gettempdir()}

STATIC_PIE = ["-nostdlib", "-static-pie", "-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack",
              "-Wl,-e,_arx_entry", "-Wl,--unique=.text.arx_entry", "-Wl,--build-id=none"]
GATED = ["--gated-symbol", "service_run", "--role-gate", "service_run=role_gate_dispatch:1",
         "--allow-gate-write-symbol", "arx_entry_gate"]


def _unavailable() -> str:
    if not sys.platform.startswith("linux") or platform.machine() not in ("x86_64", "AMD64"):
        return f"needs Linux x86_64, running {sys.platform}/{platform.machine()}"
    for tool in ("cc", "objdump"):
        if shutil.which(tool, path=ENV["PATH"]) is None:
            return f"{tool} not found"
    return ""


class CompiledFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reason = _unavailable()
        if reason:
            if REQUIRE:
                raise AssertionError(f"ARX_ENTRY_VERIFY_REQUIRE_ELF=1 but {reason}")
            raise unittest.SkipTest(reason)
        root = os.environ.get("TMP") or os.environ.get("TMPDIR") or None
        cls.tmp = tempfile.TemporaryDirectory(prefix="arx-entry-elf-", dir=root)
        cls.dir = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        tmp = getattr(cls, "tmp", None)
        if tmp is not None:
            tmp.cleanup()

    def build(self, name: str, variant: str = None, flags=(), link=STATIC_PIE) -> Path:
        out = self.dir / name
        cmd = ["cc", *link, *flags, "-o", str(out), str(SOURCE)]
        if variant:
            cmd.insert(1, f"-DVARIANT_{variant}")
        proc = subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, f"{' '.join(cmd)}\n{proc.stderr}")
        return out

    def verify(self, binary: Path, *args: str):
        proc = subprocess.run([sys.executable, "-I", "-B", str(VERIFY), str(binary), "--json", *args],
                              env=ENV, capture_output=True, text=True, timeout=120, check=False)
        report = json.loads(proc.stdout)
        return proc.returncode, report

    def assertPasses(self, binary: Path, *args: str):
        status, report = self.verify(binary, *args)
        self.assertEqual(status, 0, json.dumps(report, indent=1))
        self.assertTrue(report["ok"])
        return report

    def assertFails(self, binary: Path, *codes: str, args=()):
        status, report = self.verify(binary, *args)
        self.assertEqual(status, 1, json.dumps(report, indent=1))
        got = {v["code"] for v in report["violations"]}
        self.assertTrue(set(codes) <= got, f"expected {codes}, got {sorted(got)}")
        return report

    # -- positive ----------------------------------------------------------
    def test_positive_static_pie_passes_and_refuses_at_runtime(self):
        binary = self.build("positive")
        report = self.assertPasses(binary)
        names = sorted({s["name"] for s in report["facts"]["syscalls"]})
        self.assertEqual(names, ["exit_group", "getpid", "getuid"])
        self.assertEqual(len(report["facts"]["handoff_edges"]), 1)
        self.assertGreaterEqual(report["facts"]["relocations"], 1)  # rel_slot exists, untouched
        run = subprocess.run([str(binary)], env={}, capture_output=True, timeout=10, check=False)
        self.assertEqual(run.returncode, 0 if os.getuid() == 0 else 3)

    def test_stripped_binary_fails(self):
        self.assertFails(self.build("stripped", flags=["-s"]), "missing-symtab")

    # -- fixture 1: relocation or constructor before validation -----------
    def test_1a_relocated_pointer_read_fails(self):
        self.assertFails(self.build("reloc", "RELOC_READ"), "relocated-access", "writable-access")

    def test_1b_irelative_fails(self):
        self.assertFails(self.build("irelative", "IRELATIVE"), "reloc-irelative")

    def test_1b_entry_at_start_fails(self):
        binary = self.build("entry-start", flags=["-Wl,-e,_start"])
        self.assertFails(binary, "entry-mismatch", "entry-is-handoff")

    # -- fixture 2: libc, allocator or TLS before validation --------------
    def test_2a_call_outside_entry_section_fails(self):
        self.assertFails(self.build("call-outside", "CALL_OUTSIDE"), "branch-outside-entry")

    def test_2b_tls_canary_read_fails(self):
        self.assertFails(self.build("tls", "TLS"), "tls-access")

    # -- fixture 3: PT_INTERP / DT_NEEDED and hardening -------------------
    def test_3a_dynamic_executable_fails(self):
        link = ["-nostartfiles", "-pie", "-Wl,--no-as-needed", "-Wl,-z,relro", "-Wl,-z,now",
                "-Wl,-z,noexecstack", "-Wl,-e,_arx_entry", "-Wl,--unique=.text.arx_entry"]
        self.assertFails(self.build("dynamic", link=link), "pt-interp", "dt-needed")

    def test_3b_missing_relro_bind_now_or_nx_stack_fails(self):
        for name, flag, code in (("norelro", "-Wl,-z,norelro", "missing-relro"),
                                 ("lazy", "-Wl,-z,lazy", "missing-bind-now"),
                                 ("execstack", "-Wl,-z,execstack", "exec-stack")):
            with self.subTest(code=code):
                self.assertFails(self.build(name, flags=[flag]), code)

    # -- fixture 4: refusal branch falls through --------------------------
    def test_4a_refusal_without_ud2_or_exit_fails(self):
        self.assertFails(self.build("no-ud2", "NO_UD2"), "exit-without-ud2", "refusal-fallthrough-to-app")
        self.assertFails(self.build("no-exit", "NO_EXIT"), "falls-off-entry-section")

    def test_4c_refusal_falling_through_to_application_code_fails(self):
        self.assertFails(self.build("refusal-start", "REFUSAL_TO_START"),
                         "refusal-fallthrough-to-app", "exit-without-ud2")
        self.assertFails(self.build("refusal-app", "REFUSAL_TO_APP"),
                         "refusal-fallthrough-to-app", "branch-outside-entry")
        self.assertFails(self.build("check-app", "CHECK_TO_APP"),
                         "check-branch-to-app", "branch-outside-entry")

    def test_4b_refusal_status_other_than_three_fails(self):
        self.assertFails(self.build("status-1", "EXIT_STATUS_1"), "exit-status")
        self.assertFails(self.build("status-reg", "EXIT_STATUS_REG"), "exit-status")

    # -- additional controls ----------------------------------------------
    def test_5_nonconstant_and_forbidden_syscalls_fail(self):
        self.assertFails(self.build("nonconst", "NONCONST_SYSCALL"), "syscall-nonconstant")
        self.assertFails(self.build("execve", "EXECVE"), "syscall-forbidden")

    def test_6_indirect_branches_fail(self):
        self.assertFails(self.build("icall", "INDIRECT_CALL"), "indirect-branch")
        self.assertFails(self.build("ijmp", "INDIRECT_JMP"), "indirect-branch")

    def test_7_gated_symbol_needs_the_role_token(self):
        report = self.assertPasses(self.build("gated-ok", "GATED_OK"), *GATED)
        self.assertEqual([e["callers"] for e in report["facts"]["gated_edges"]], [["role_gate_dispatch"]])
        self.assertEqual(report["facts"]["gate_tokens_written"], [1])
        for name, variant, code in (
                ("gated-unchecked", "GATED_UNCHECKED", "role-gate-unchecked"),
                ("gated-wrong-token", "GATED_WRONG_TOKEN", "role-gate-wrong-token"),
                ("gated-ne-branch", "GATED_NE_BRANCH", "role-gate-inequal-branch"),
                ("gated-rogue-write", "GATED_ROGUE_WRITE", "gate-reference"),
                ("gated-rogue-call", "GATED_ROGUE_CALL", "gated-edge")):
            with self.subTest(variant=variant):
                self.assertFails(self.build(name, variant), code, args=GATED)


if __name__ == "__main__":
    unittest.main()
