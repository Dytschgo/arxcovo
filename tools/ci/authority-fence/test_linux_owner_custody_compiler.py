"""Sibling-scope compiler visibility controls for Linux owner custody."""

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
IS_LINUX_X64 = sys.platform.startswith("linux") and os.uname().machine == "x86_64"
REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)

POSITIVE_PORTABLE = """
use crate::vm::linux_test_admission::owner_custody::{
    EndpointProof, InstalledOwnerScope, OwnerChildProof, ScopeIdentity,
};
pub fn _use_proofs(
    scope: InstalledOwnerScope,
    child: OwnerChildProof,
    endpoints: EndpointProof,
) -> (ScopeIdentity, OwnerChildProof, EndpointProof) {
    (scope.identity(), child, endpoints)
}
"""

POSITIVE_LINUX = (
    POSITIVE_PORTABLE
    + """
use std::os::unix::net::UnixStream;
use crate::vm::linux_test_admission::{
    Binding, Refusal,
    owner_custody::{AttemptKey, ChildToken, EndpointObservationStage, InstalledIssuer, SpawnPolicy},
};
pub fn _use_issuer(
    stream: &UnixStream,
    binding: &Binding,
    key: AttemptKey,
    token: ChildToken,
    _policy: SpawnPolicy<'_>,
) -> Result<(), Refusal> {
    let issuer = InstalledIssuer::open_installed(stream)?;
    let _scope = issuer.scope()?;
    let _child = issuer.child(binding, key)?;
    let _ep = issuer.endpoints(binding, EndpointObservationStage::PreExec, key)?;
    let _k = token.attempt_key();
    Ok(())
}
"""
)

MOD = "crate::vm::linux_test_admission::owner_custody"
IMPORT_PRIVACY_PORTABLE = [
    ("scope_witness", {"E0603"}, "ScopeWitness", f"use {MOD}::ScopeWitness as _W1;"),
    ("child_witness", {"E0603"}, "ChildWitness", f"use {MOD}::ChildWitness as _W2;"),
    ("endpoint_witness", {"E0603"}, "EndpointWitness", f"use {MOD}::EndpointWitness as _W3;"),
    ("child_evidence", {"E0603"}, "ChildEvidence", f"use {MOD}::ChildEvidence as _E1;"),
    ("endpoint_evidence", {"E0603"}, "EndpointEvidence", f"use {MOD}::EndpointEvidence as _E2;"),
    ("endpoint_stage", {"E0603"}, "EndpointStage", f"use {MOD}::EndpointStage as _E3;"),
    ("fixtures_absent", {"E0432", "E0603"}, "fixtures", f"use {MOD}::fixtures as _F1;"),
]
IMPORT_PRIVACY_LINUX = [
    ("native_mod_private", {"E0603"}, "native", f"use {MOD}::native as _N1;"),
]

MEMBER_PRIVACY_HEADER_PORTABLE = (
    f"use {MOD}::{{EndpointProof, InstalledOwnerScope, OwnerChildProof, ScopeIdentity}};\n"
)
MEMBER_PRIVACY_HEADER_LINUX = (
    MEMBER_PRIVACY_HEADER_PORTABLE + f"use {MOD}::{{ChildToken, InstalledIssuer}};\n"
)

MEMBER_PRIVACY_PORTABLE = [
    ("scope_attest", {"E0624"}, "attest", "pub fn _m1() { let _ = InstalledOwnerScope::attest; }"),
    ("child_observe", {"E0624"}, "observe", "pub fn _m2() { let _ = OwnerChildProof::observe; }"),
    ("endpoint_observe", {"E0624"}, "observe", "pub fn _m3() { let _ = EndpointProof::observe; }"),
    ("scope_tuple_ctor", {"E0423", "E0451"}, "InstalledOwnerScope", "pub fn _m4(id: ScopeIdentity) -> InstalledOwnerScope { InstalledOwnerScope(id) }"),
    ("scope_tuple_field", {"E0616"}, ".0", "pub fn _m5(s: InstalledOwnerScope) { let _ = s.0; }"),
]
STRUCT_PRIVACY_PORTABLE = [
    ("child_struct_ctor", {"E0451"}, "OwnerChildProof", "pub fn _s1(c: OwnerChildProof) -> OwnerChildProof { OwnerChildProof { scope: loop {}, ..c } }"),
    ("endpoint_struct_ctor", {"E0451"}, "EndpointProof", "pub fn _s2(e: EndpointProof) -> EndpointProof { EndpointProof { scope: loop {}, ..e } }"),
]
STRUCT_PRIVACY_LINUX = [
    ("issuer_struct_private", {"E0451"}, "InstalledIssuer", "pub fn _s3(i: InstalledIssuer) -> InstalledIssuer { InstalledIssuer { registry: loop {}, ..i } }"),
    ("child_token_private", {"E0451"}, "ChildToken", "pub fn _s4(t: ChildToken) -> ChildToken { ChildToken { identity: [0; 16], ..t } }"),
]

WRAPPER_PY = """import json, os, subprocess, sys
args = sys.argv[1:]
for i in range(len(args) - 1):
    if args[i] == "--crate-name" and args[i + 1] == "arxd":
        if "--crate-type" in args and "lib" in args and "--test" not in args:
            with open(os.environ["ARX_CAPTURE_JSON"], "w", encoding="utf-8") as fh:
                json.dump({"argv": args, "env": dict(os.environ)}, fh)
sys.exit(subprocess.call(args))
"""


def _reject_link(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"refused symlink in tracked tree: {path}")
    if REPARSE_FLAG and (getattr(st, "st_file_attributes", 0) & REPARSE_FLAG):
        raise RuntimeError(f"refused reparse point in tracked tree: {path}")


def _copy_safe(src: Path, dst: Path) -> None:
    _reject_link(src)
    dst.mkdir(parents=True, exist_ok=True)
    for entry in os.scandir(src):
        child = Path(entry.path)
        _reject_link(child)
        target = dst / entry.name
        if entry.is_dir(follow_symlinks=False):
            _copy_safe(child, target)
        elif entry.is_file(follow_symlinks=False):
            shutil.copy2(child, target)


def _parse_errors(stderr: str) -> list[dict]:
    found = []
    for line in stderr.splitlines():
        if not line.strip():
            continue
        if not line.startswith("{"):
            raise ValueError(f"non-JSON rustc output: {line[:120]!r}")
        diag = json.loads(line)
        if diag.get("$message_type", "diagnostic") != "diagnostic":
            continue
        if diag.get("level") != "error":
            continue
        msg = diag.get("message", "")
        if msg.startswith("aborting due to"):
            continue
        spans = [s for s in diag.get("spans", []) if s.get("is_primary")] or diag.get("spans", [])
        text = "\n".join(row.get("text", "") for s in spans for row in s.get("text", []))
        found.append({
            "code": (diag.get("code") or {}).get("code"),
            "msg": msg,
            "files": [s.get("file_name", "") for s in spans],
            "lines": {s.get("line_start") for s in spans if s.get("line_start")},
            "text": text,
        })
    return found


def _build_rustc_cmd(captured: list[str], lib_rs: Path, out_dir: Path) -> list[str]:
    cmd = [captured[0]]
    skip_next = False
    for arg in captured[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg in ("--out-dir", "--error-format", "--json"):
            skip_next = True
            continue
        if arg.startswith(("--emit=", "--error-format=", "--json=")):
            continue
        if arg.replace("\\", "/").endswith("crates/arxd/src/lib.rs"):
            cmd.append(str(lib_rs))
            continue
        cmd.append(arg)
    cmd.extend(["--out-dir", str(out_dir), "--emit=metadata", "--error-format=json"])
    return cmd


class LinuxOwnerCustodyCompilerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="arx-custody-probe-")
        scratch = Path(cls._tmp.name)
        _copy_safe(ROOT / "crates" / "arxd" / "src", scratch / "crates" / "arxd" / "src")
        _copy_safe(ROOT / "packaging", scratch / "packaging")
        cls.lib_rs = scratch / "crates" / "arxd" / "src" / "lib.rs"
        cls.probe_rs = scratch / "crates" / "arxd" / "src" / "vm" / "_custody_probe.rs"
        vm_mod = scratch / "crates" / "arxd" / "src" / "vm" / "mod.rs"
        vm_mod.write_text(
            vm_mod.read_text(encoding="utf-8") + "\nmod _custody_probe;\n",
            encoding="utf-8",
        )
        cls.out_dir = scratch / "out"
        cls.out_dir.mkdir()
        wrapper_py = scratch / "capture.py"
        wrapper_py.write_text(WRAPPER_PY, encoding="utf-8")
        if os.name == "nt":
            wrapper = scratch / "capture.cmd"
            wrapper.write_text(f'@"{sys.executable}" -I -B "{wrapper_py}" %*\r\n', encoding="utf-8")
        else:
            wrapper = scratch / "capture.sh"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -B "{wrapper_py}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o700)
        capture_json = scratch / "captured.json"
        env = os.environ.copy()
        env["RUSTC_WORKSPACE_WRAPPER"] = str(wrapper)
        env["ARX_CAPTURE_JSON"] = str(capture_json)
        env["CARGO_INCREMENTAL"] = "0"
        proc = subprocess.run(
            ["cargo", "rustc", "--locked", "--jobs", "1", "-p", "arxd", "--lib", "--", "--emit=metadata"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0 or not capture_json.is_file():
            raise RuntimeError(f"failed to capture arxd rustc invocation:\n{proc.stderr}")
        data = json.loads(capture_json.read_text(encoding="utf-8"))
        cls.rustc_cmd = _build_rustc_cmd(data["argv"], cls.lib_rs, cls.out_dir)
        cls.rustc_env = {
            k: v for k, v in data["env"].items()
            if k not in ("RUSTC_WORKSPACE_WRAPPER", "ARX_CAPTURE_JSON")
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _compile_probe(self, source: str) -> tuple[int, list[dict]]:
        self.probe_rs.write_text(source, encoding="utf-8")
        proc = subprocess.run(
            self.rustc_cmd, cwd=ROOT, env=self.rustc_env,
            capture_output=True, text=True, check=False,
        )
        return proc.returncode, _parse_errors(proc.stderr)

    def _assert_negative_batch(self, header: str, cases: list[tuple[str, set[str], str, str]]) -> None:
        base_line = header.count("\n")
        body = "\n".join(stmt for _, _, _, stmt in cases) + "\n"
        status, errs = self._compile_probe(header + body)
        self.assertNotEqual(status, 0, "negative batch unexpectedly compiled")
        self.assertTrue(errs, "negative batch failed without structured diagnostics")
        for diag in errs:
            self.assertTrue(
                any(f.endswith("_custody_probe.rs") for f in diag["files"]),
                f"error outside probe: {diag}",
            )
        for idx, (name, codes, ident, _) in enumerate(cases, start=1):
            line_no = base_line + idx
            with self.subTest(case=name):
                matched = any(
                    d["code"] in codes
                    and line_no in d["lines"]
                    and (ident in d["msg"] or ident in d["text"])
                    for d in errs
                )
                self.assertTrue(
                    matched,
                    f"{name} (line {line_no}): expected {codes} mentioning {ident!r}, got {errs}",
                )

    def test_positive_vm_sibling_uses_opaque_proofs(self) -> None:
        src = POSITIVE_LINUX if IS_LINUX_X64 else POSITIVE_PORTABLE
        status, errs = self._compile_probe(src)
        self.assertEqual(status, 0, f"positive control failed: {errs}")
        self.assertEqual(errs, [])

    def test_negative_vm_sibling_cannot_import_private_witnesses_or_fixtures(self) -> None:
        cases = list(IMPORT_PRIVACY_PORTABLE)
        if IS_LINUX_X64:
            cases.extend(IMPORT_PRIVACY_LINUX)
        self._assert_negative_batch("", cases)

    def test_negative_vm_sibling_cannot_call_issuers_or_access_tuple_fields(self) -> None:
        self._assert_negative_batch(MEMBER_PRIVACY_HEADER_PORTABLE, MEMBER_PRIVACY_PORTABLE)

    def test_negative_vm_sibling_cannot_construct_proof_or_issuer_structs(self) -> None:
        header = MEMBER_PRIVACY_HEADER_LINUX if IS_LINUX_X64 else MEMBER_PRIVACY_HEADER_PORTABLE
        cases = list(STRUCT_PRIVACY_PORTABLE)
        if IS_LINUX_X64:
            cases.extend(STRUCT_PRIVACY_LINUX)
        self._assert_negative_batch(header, cases)


if __name__ == "__main__":
    unittest.main()
