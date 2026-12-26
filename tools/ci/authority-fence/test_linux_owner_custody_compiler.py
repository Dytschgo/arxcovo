"""Sibling-scope compiler visibility controls for Linux owner custody."""

import importlib.util, json, os, shutil, stat, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
IS_LINUX_X64 = sys.platform.startswith("linux") and os.uname().machine == "x86_64"
REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
MOD = "crate::vm::linux_test_admission::owner_custody"
_SPEC = importlib.util.spec_from_file_location("linux_guest_fence_probes", Path(__file__).with_name("linux_guest_fence_probes.py"))
P = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(P)
_SPEC = importlib.util.spec_from_file_location("linux_f3_probes", Path(__file__).with_name("linux_f3_probes.py"))
F3 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(F3)
ALLOWED_ENV = frozenset(
    "CARGO CARGO_CRATE_NAME CARGO_HOME CARGO_MANIFEST_DIR CARGO_MANIFEST_PATH "
    "CARGO_PKG_AUTHORS CARGO_PKG_DESCRIPTION CARGO_PKG_HOMEPAGE CARGO_PKG_LICENSE "
    "CARGO_PKG_LICENSE_FILE CARGO_PKG_NAME CARGO_PKG_README CARGO_PKG_REPOSITORY "
    "CARGO_PKG_RUST_VERSION CARGO_PKG_VERSION CARGO_PKG_VERSION_MAJOR "
    "CARGO_PKG_VERSION_MINOR CARGO_PKG_VERSION_PATCH CARGO_PKG_VERSION_PRE "
    "CARGO_PRIMARY_PACKAGE CARGO_TARGET_DIR CARGO_TARGET_TMPDIR COMSPEC DEBUG DYLD_LIBRARY_PATH "
    "HOST LD_LIBRARY_PATH NUM_JOBS OPT_LEVEL OUT_DIR PATH PATHEXT PROGRAMFILES PROGRAMFILES(X86) "
    "RUSTUP_HOME RUSTUP_TOOLCHAIN SYSTEMDRIVE SYSTEMROOT TARGET TEMP TMP TMPDIR WINDIR".split()
)

POSITIVE_PORTABLE = f"""
use {MOD}::{{EndpointProof, InstalledOwnerScope, OwnerChildProof, ScopeIdentity}};
pub fn _use_proofs(
    scope: InstalledOwnerScope, child: OwnerChildProof, endpoints: EndpointProof,
) -> (ScopeIdentity, OwnerChildProof, EndpointProof) {{ (scope.identity(), child, endpoints) }}
"""
POSITIVE_LINUX = POSITIVE_PORTABLE + f"""
use std::{{os::unix::net::UnixStream, time::Instant}};
use crate::vm::linux_test_admission::{{Binding, Refusal}};
use {MOD}::{{AttemptKey, ChildClosureReceipt, ChildToken, EndpointObservationStage, InstalledIssuer, SpawnPolicy}};
pub fn _use_issuer(
    stream: &UnixStream, authority: &UnixStream, binding: &Binding, key: AttemptKey, token: ChildToken, _p: SpawnPolicy<'_>,
) -> Result<ChildClosureReceipt, Refusal> {{
    let issuer = InstalledIssuer::open_installed(stream, authority)?;
    let (_s, _c) = (issuer.scope()?, issuer.child(binding, key)?);
    let _ep = issuer.endpoints(binding, EndpointObservationStage::PreExec, key)?;
    let _ = issuer.connect_registered_endpoints(binding, token.attempt_key())?;
    issuer.wait_and_retire(key, Instant::now())
}}
""" + P.POSITIVE

IMPORT_PORTABLE = [
    ("scope_witness", {"E0603"}, "ScopeWitness", f"use {MOD}::ScopeWitness as _W1;"),
    ("child_witness", {"E0603"}, "ChildWitness", f"use {MOD}::ChildWitness as _W2;"),
    ("endpoint_witness", {"E0603"}, "EndpointWitness", f"use {MOD}::EndpointWitness as _W3;"),
    ("child_evidence", {"E0603"}, "ChildEvidence", f"use {MOD}::ChildEvidence as _E1;"),
    ("endpoint_evidence", {"E0603"}, "EndpointEvidence", f"use {MOD}::EndpointEvidence as _E2;"),
    ("endpoint_stage", {"E0603"}, "EndpointStage", f"use {MOD}::EndpointStage as _E3;"),
    ("fixtures_absent", {"E0432", "E0603"}, f"{MOD}::fixtures as _F1", f"use {MOD}::fixtures as _F1;"),
]
ADM = "crate::vm::linux_test_admission::native"
INSTALLED = "crate::service::linux_test_installed"
IMPORT_LINUX = [
    ("service_mod_private", {"E0603"}, "service", f"use {MOD}::service as _S;"),
    ("service_probe_ctor", {"E0603"}, "service", f"use {MOD}::service::ServiceScopeProbe as _Probe;"),
    ("session_mod_private", {"E0603"}, "session", f"use {INSTALLED}::session as _M;"),
    ("native_mod_private", {"E0603"}, "native", f"use {MOD}::native as _N1;"),
    ("persisted_closure_private", {"E0603"}, "closure", f"use {ADM}::closure::Closure as _N2;"),
] + P.IMPORT + F3.IMPORT
HEADER_PORTABLE = (
    "use crate::vm::linux_test_admission::{Binding, EndpointBinding};\n"
    f"use {MOD}::{{EndpointProof, InstalledOwnerScope, OwnerChildProof, ScopeIdentity}};\nstruct _Fake;\n"
)
HEADER_LINUX = HEADER_PORTABLE + (
    f"use {MOD}::{{AttemptKey, ChildClosureReceipt, ChildToken, InstalledIssuer}};\nuse {ADM}::ClosureEvidence;\n"
) + P.HEADER
TRAIT_AND_CALL_PORTABLE = [
    ("impl_scope_witness", {"E0603"}, "ScopeWitness", {"E0046"}, f"impl {MOD}::ScopeWitness for _Fake {{}}"),
    ("impl_child_witness", {"E0603"}, "ChildWitness", {"E0046", "E0277"}, f"impl {MOD}::ChildWitness for _Fake {{}}"),
    ("impl_endpoint_witness", {"E0603"}, "EndpointWitness", {"E0046"}, f"impl {MOD}::EndpointWitness for _Fake {{}}"),
    ("call_attest_fabricated", {"E0624"}, "attest", {"E0277"}, "pub fn _m1(id: ScopeIdentity) { let _ = InstalledOwnerScope::attest(&id); }"),
    ("call_child_observe", {"E0624"}, "observe", {"E0277"}, "pub fn _m2(b: &Binding) { let _ = OwnerChildProof::observe(b, &()); }"),
    ("call_endpoint_observe", {"E0624"}, "observe", {"E0277"}, "pub fn _m3(b: &Binding, e: EndpointBinding) { let _ = EndpointProof::observe(b, e, None::<&()>, &()); }"),
    ("scope_tuple_ctor", {"E0423"}, "InstalledOwnerScope", set(), "pub fn _m4(id: ScopeIdentity) -> InstalledOwnerScope { InstalledOwnerScope(id) }"),
    ("scope_tuple_field", {"E0616"}, "0", set(), "pub fn _m5(s: InstalledOwnerScope) { let _ = s.0; }"),
]
TRAIT_AND_CALL_LINUX = [
    ("attest_accepted_fabricated", {"E0308"}, "&id", set(), "pub fn _b2_fake(id: ScopeIdentity) { let _ = InstalledOwnerScope::attest_accepted(&id); }"),
    ("session_assemble_private", {"E0624"}, "assemble", set(), f"pub fn _b2_build() {{ let _ = {INSTALLED}::ActorSession::assemble; }}"),
    ("session_field_private", {"E0616"}, "pidfd", set(), f"pub fn _b2_field(s: &{INSTALLED}::ActorSession) {{ let _ = &s.pidfd; }}"),
    ("open_installed_fabricated_scope", {"E0308"}, "id", set(), "pub fn _m6(id: ScopeIdentity, a: &std::os::unix::net::UnixStream) { let _ = InstalledIssuer::open_installed(id, a); }"),
    ("issuer_test_ctor_absent", {"E0599"}, "from_parts", set(), "pub fn _m7() { let _ = InstalledIssuer::from_parts; }"),
    ("receipt_ctor_private", {"E0624"}, "new", set(), "pub fn _m8() { let _ = ChildClosureReceipt::new; }"),
    ("receipt_test_ctor_absent", {"E0599"}, "fixture", set(), "pub fn _m9() { let _ = ChildClosureReceipt::fixture; }"),
    # Tuple-privacy errors stop rustc before E0451, so they share this typeck-phase batch.
    ("receipt_tuple_ctor", {"E0423"}, "ChildClosureReceipt", set(), "pub fn _s5(k: AttemptKey) -> ChildClosureReceipt { ChildClosureReceipt(k, [1; 16], loop {}, loop {}) }"),
    ("receipt_tuple_field", {"E0616"}, "1", set(), "pub fn _s6(r: ChildClosureReceipt) -> [u8; 16] { r.1 }"),
    ("closure_evidence_ctor", {"E0423"}, "ClosureEvidence", set(), "pub fn _s7() -> ClosureEvidence { ClosureEvidence(loop {}) }"),
    ("closure_evidence_field", {"E0616"}, "0", set(), "pub fn _s8(e: ClosureEvidence) { let _ = e.0; }"),
] + P.CALL
STRUCT_PORTABLE = [
    ("child_struct_ctor", {"E0451"}, "scope: loop {}", "pub fn _s1(c: OwnerChildProof) -> OwnerChildProof { OwnerChildProof { scope: loop {}, ..c } }"),
    ("endpoint_struct_ctor", {"E0451"}, "scope: loop {}", "pub fn _s2(e: EndpointProof) -> EndpointProof { EndpointProof { scope: loop {}, ..e } }"),
]
STRUCT_LINUX = [
    # Every issuer field has a private type; rustc adds a code-less same-line privacy error.
    ("issuer_struct_private", {"E0451"}, "registry: loop {}", {None}, "pub fn _s3(i: InstalledIssuer) -> InstalledIssuer { InstalledIssuer { registry: loop {}, ..i } }"),
    ("child_token_private", {"E0451"}, "identity: [0; 16]", "pub fn _s4(t: ChildToken) -> ChildToken { ChildToken { identity: [0; 16], ..t } }"),
] + P.STRUCT
WRAPPER_PY = f"""import json, os, subprocess, sys
ALLOWED = {sorted(ALLOWED_ENV)!r}
args = sys.argv[1:]
for i in range(len(args) - 1):
    if args[i] == "--crate-name" and args[i + 1] == "arxd" and "--crate-type" in args and "lib" in args and "--test" not in args:
        env = {{k: os.environ[k] for k in ALLOWED if k in os.environ}}
        capture = os.environ["ARX_CAPTURE_JSON"]
        partial = f"{{capture}}.{{os.getpid()}}.tmp"
        with open(partial, "w", encoding="utf-8") as fh:
            json.dump({{"argv": args, "env": env}}, fh)
        os.replace(partial, capture)
sys.exit(subprocess.call(args))
"""


def _reject_link(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or (REPARSE_FLAG and (getattr(st, "st_file_attributes", 0) & REPARSE_FLAG)):
        raise RuntimeError(f"refused symlink/reparse point in tracked tree: {path}")


def _reject_ancestors(root: Path, rel: Path, checked: set[Path]) -> None:
    cur = root
    if cur not in checked:
        _reject_link(cur)
        checked.add(cur)
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise RuntimeError(f"refused unsafe tracked path: {rel}")
        cur = cur / part
        if cur not in checked:
            _reject_link(cur)
            checked.add(cur)


def _copy_tracked(root: Path, dst: Path) -> None:
    # Linux lib builds also `#[path]`-include crates/arxd/tests/support (C13 diagnostics).
    specs = ["crates/arxd/src", "crates/arxd/tests/support", "packaging"]
    proc = subprocess.run(["git", "ls-files", "-z", "--", *specs], cwd=root, capture_output=True, check=True)
    checked: set[Path] = set()
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel = Path(raw.decode("utf-8"))
        if rel.is_absolute():
            raise RuntimeError(f"refused absolute tracked path: {rel}")
        _reject_ancestors(root, rel, checked)
        src = root / rel
        if not stat.S_ISREG(os.lstat(src).st_mode):
            raise RuntimeError(f"refused non-regular tracked entry: {src}")
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _span_excerpt(span: dict) -> str:
    rows = span.get("text") or []
    if len(rows) != 1:
        return "\n".join(r.get("text", "") for r in rows)
    cs = max(int(span.get("column_start", 1)) - 1, 0)
    ce = max(int(span.get("column_end", cs + 1)) - 1, cs)
    return rows[0].get("text", "")[cs:ce]


def _parse_errors(stderr: str) -> list[dict]:
    found = []
    for line in stderr.splitlines():
        if not line.strip():
            continue
        if not line.startswith("{"):
            raise ValueError(f"non-JSON rustc output: {line[:120]!r}")
        diag = json.loads(line)
        if diag.get("$message_type", "diagnostic") != "diagnostic" or diag.get("level") != "error":
            continue
        if diag.get("message", "").startswith("aborting due to"):
            continue
        spans = [s for s in diag.get("spans", []) if s.get("is_primary")] or diag.get("spans", [])
        found.append({
            "code": (diag.get("code") or {}).get("code"),
            "msg": diag.get("message", ""),
            "files": [s.get("file_name", "") for s in spans],
            "lines": {s.get("line_start") for s in spans if s.get("line_start")},
            "spans": [_span_excerpt(s) for s in spans],
        })
    return found


def _build_rustc_cmd(captured: list[str], lib_rs: Path, out_dir: Path) -> list[str]:
    cmd, skip = [captured[0]], False
    for arg in captured[1:]:
        if skip:
            skip = False
            continue
        if arg in ("--out-dir", "--error-format", "--json"):
            skip = True
            continue
        if arg.startswith(("--emit=", "--error-format=", "--json=")):
            continue
        cmd.append(str(lib_rs) if arg.replace("\\", "/").endswith("crates/arxd/src/lib.rs") else arg)
    cmd.extend(["--out-dir", str(out_dir), "--emit=metadata", "--error-format=json"])
    return cmd


class CaptureWrapperTests(unittest.TestCase):
    """The rustc wrapper under parallel Cargo jobs, with Python standing in for rustc."""

    LIB = ["--crate-name", "arxd", "--crate-type", "lib"]

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="arx-capture-wrapper-")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.capture = self.dir / "captured.json"
        self.env = {**os.environ, "ARX_CAPTURE_JSON": str(self.capture), "ARX_NOT_ALLOWLISTED": "x"}

    def _start(self, crate_args: list[str], status: int = 0) -> tuple[list[str], subprocess.Popen]:
        rustc = [sys.executable, "-I", "-c", f"raise SystemExit({status})", *crate_args]
        return rustc, subprocess.Popen([sys.executable, "-I", "-B", "-c", WRAPPER_PY, *rustc], env=self.env)

    def test_parallel_invocations_capture_only_the_arxd_library(self) -> None:
        others = [
            ["--crate-name", "arx_entry", "--crate-type", "lib"],
            ["--crate-name", "arxd", "--crate-type", "bin"],
            [*self.LIB, "--test"],
        ]
        started = [self._start(args) for args in [*others, self.LIB, *others]]
        self.assertEqual([proc.wait(timeout=60) for _, proc in started], [0] * len(started))
        data = json.loads(self.capture.read_text(encoding="utf-8"))
        self.assertEqual(data["argv"], started[len(others)][0])
        self.assertLessEqual(set(data["env"]), ALLOWED_ENV)
        self.assertEqual([p.name for p in self.dir.iterdir()], ["captured.json"], "no partial file may remain")

    def test_other_crates_write_no_capture_and_compiler_status_is_kept(self) -> None:
        _, proc = self._start(["--crate-name", "arx_entry", "--crate-type", "lib"], status=7)
        self.assertEqual(proc.wait(timeout=60), 7)
        self.assertEqual(list(self.dir.iterdir()), [])
        _, proc = self._start(self.LIB, status=9)
        self.assertEqual(proc.wait(timeout=60), 9)

    def test_an_interrupted_write_is_never_visible_as_the_capture(self) -> None:
        def interrupted(_data: dict, fh) -> None:
            fh.write('{"argv": [')
            raise OSError("interrupted")

        with (
            mock.patch.dict(os.environ, self.env), mock.patch.object(sys, "argv", ["capture.py", "rustc", *self.LIB]),
            mock.patch.object(json, "dump", interrupted), self.assertRaisesRegex(OSError, "interrupted"),
        ):
            exec(compile(WRAPPER_PY, "capture.py", "exec"), {"__name__": "__main__"})
        self.assertFalse(self.capture.exists())


class LinuxOwnerCustodyCompilerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="arx-custody-probe-")
        scratch = Path(cls._tmp.name)
        _copy_tracked(ROOT, scratch)
        cls.lib_rs = scratch / "crates" / "arxd" / "src" / "lib.rs"
        cls.probe_rs = scratch / "crates" / "arxd" / "src" / "vm" / "_custody_probe.rs"
        vm_mod = scratch / "crates" / "arxd" / "src" / "vm" / "mod.rs"
        vm_mod.write_text(vm_mod.read_text(encoding="utf-8") + "\nmod _custody_probe;\n", encoding="utf-8")
        # F-3 probe sites share this scratch copy and capture (no second capture class).
        cls.sites, cls.f3_probes = {"vm": "vm/_custody_probe.rs"}, {}
        for key, (parent, probe) in (F3.SITES.items() if IS_LINUX_X64 else ()):
            parent_file = scratch / "crates" / "arxd" / "src" / parent
            parent_file.write_text(parent_file.read_text(encoding="utf-8") + "\nmod _f3_probe;\n", encoding="utf-8")
            cls.f3_probes[key] = scratch / "crates" / "arxd" / "src" / probe
            cls.f3_probes[key].write_text("", encoding="utf-8")
            cls.sites[key] = probe
        cls.out_dir = scratch / "out"
        cls.out_dir.mkdir()
        wrapper_py = scratch / "capture.py"
        wrapper_py.write_text(WRAPPER_PY, encoding="utf-8")
        wrapper = scratch / ("capture.cmd" if os.name == "nt" else "capture.sh")
        if os.name == "nt":
            wrapper.write_text(f'@"{sys.executable}" -I -B "{wrapper_py}" %*\r\n', encoding="utf-8")
        else:
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -B "{wrapper_py}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o700)
        capture_json = scratch / "captured.json"
        env = {k: os.environ[k] for k in ALLOWED_ENV if k in os.environ}
        env.update({"RUSTC_WORKSPACE_WRAPPER": str(wrapper), "ARX_CAPTURE_JSON": str(capture_json), "CARGO_INCREMENTAL": "0"})
        # CI caches dependencies built without debuginfo. ALLOWED_ENV drops CARGO_PROFILE_DEV_DEBUG,
        # so name the same setting here; otherwise Cargo rebuilds the whole dependency graph.
        proc = subprocess.run(
            ["cargo", "rustc", "--locked", "--config", "profile.dev.debug=0", "-p", "arxd", "--lib", "--", "--emit=metadata"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0 or not capture_json.is_file():
            raise RuntimeError(f"failed to capture arxd rustc invocation:\n{proc.stderr}")
        data = json.loads(capture_json.read_text(encoding="utf-8"))
        if set(data["env"]) - ALLOWED_ENV:
            raise RuntimeError(f"unexpected non-allowlisted env keys: {set(data['env']) - ALLOWED_ENV}")
        cls.rustc_cmd, cls.rustc_env = _build_rustc_cmd(data["argv"], cls.lib_rs, cls.out_dir), data["env"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _compile_probe(self, source: str, f3: dict | None = None) -> tuple[int, list[dict]]:
        self.probe_rs.write_text(source, encoding="utf-8")
        for key, path in self.f3_probes.items():
            path.write_text((f3 or {}).get(key, ""), encoding="utf-8")
        proc = subprocess.run(self.rustc_cmd, cwd=ROOT, env=self.rustc_env, capture_output=True, text=True, check=False)
        return proc.returncode, _parse_errors(proc.stderr)

    def _site(self, diag: dict) -> str | None:
        files = {f.replace("\\", "/") for f in diag["files"]}
        return next((k for k, rel in self.sites.items() if files and all(f.endswith(rel) for f in files)), None)

    def _assert_negative_batch(self, header: str, cases: list[tuple], f3: dict | None = None) -> None:
        f3 = (f3 or {}) if IS_LINUX_X64 else {}
        batches = {"vm": (header, cases), **{k: ("", v) for k, v in f3.items()}}
        status, errs = self._compile_probe(
            header + "\n".join(c[-1] for c in cases) + "\n",
            {k: "\n".join(c[-1] for c in v) + "\n" for k, v in f3.items()},
        )
        self.assertNotEqual(status, 0, "negative batch unexpectedly compiled")
        self.assertTrue(errs, "negative batch failed without structured diagnostics")
        for d in errs:
            self.assertIsNotNone(self._site(d), f"error outside probe: {d}")
        matched: set[int] = set()
        for site, (head, site_cases) in batches.items():
            for idx, case in enumerate(site_cases, start=1):
                name, codes, expected_span = case[0], case[1], case[2]
                extra = case[3] if len(case) == 5 else set()
                line_no = head.count("\n") + idx
                ours = [(i, d) for i, d in enumerate(errs) if self._site(d) == site and d["lines"] == {line_no}]
                with self.subTest(case=name):
                    hits = [i for i, d in ours if d["code"] in codes and expected_span in d["spans"]]
                    self.assertTrue(hits, f"{name} ({site}:{line_no}): expected {codes} span {expected_span!r}, got {errs}")
                    matched.update(hits)
                    matched.update(i for i, d in ours if d["code"] in extra)
        self.assertEqual([d for i, d in enumerate(errs) if i not in matched], [], "unexpected extra compiler errors")

    def test_positive_vm_sibling_uses_opaque_proofs(self) -> None:
        if IS_LINUX_X64:
            self.assertEqual(self._compile_probe(POSITIVE_LINUX, F3.POSITIVE), (0, []))
        else:
            self.assertEqual(self._compile_probe(POSITIVE_PORTABLE), (0, []))

    def test_negative_vm_sibling_cannot_import_private_witnesses_or_fixtures(self) -> None:
        self._assert_negative_batch("", IMPORT_PORTABLE + (IMPORT_LINUX if IS_LINUX_X64 else []), F3.RESOLVE)

    def test_negative_vm_sibling_cannot_impl_witnesses_or_call_fabricated_issuers(self) -> None:
        self._assert_negative_batch(HEADER_LINUX if IS_LINUX_X64 else HEADER_PORTABLE, TRAIT_AND_CALL_PORTABLE + (TRAIT_AND_CALL_LINUX if IS_LINUX_X64 else []), F3.CALL)

    def test_negative_vm_sibling_cannot_construct_proof_or_issuer_structs(self) -> None:
        self._assert_negative_batch(HEADER_LINUX if IS_LINUX_X64 else HEADER_PORTABLE, STRUCT_PORTABLE + (STRUCT_LINUX if IS_LINUX_X64 else []), F3.STRUCT)


if __name__ == "__main__":
    unittest.main()
