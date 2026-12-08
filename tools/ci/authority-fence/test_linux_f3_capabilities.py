"""Compiler capability controls for the LH-05/06 Slice F-3a seams (alignment 7.7).

Probe modules are injected at four module depths of a scratch copy of the tracked sources, so
each check runs from the narrowest scope that could legitimately see its parent:

* ``closure::remote`` and ``seal_remote_same_boot`` stay private to ``native::closure`` (E0603);
* ``owner_custody::native::installed`` is private and its producer test roots are restricted
  (E0603/E0624);
* opaque handle and actor grant token fields are private (E0451/E0616);
* ``GrantRegistry`` is unreachable outside ``service::linux_test_installed`` (E0603, or
  E0432/E0433 while F-3b has not compiled the registry into the library).

It reuses the rustc capture, scratch copy and diagnostics parser of the owner custody probe.
"""

import importlib.util, os, subprocess, sys, unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "linux_owner_custody_compiler_harness", Path(__file__).with_name("test_linux_owner_custody_compiler.py")
)
H = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(H)
ROOT = H.ROOT
SRC = Path("crates") / "arxd" / "src" / "vm"
# (key, parent module file relative to SRC, probe file relative to SRC)
SITES = {
    "vm": ("mod.rs", "_f3_probe.rs"),
    "admission": ("linux_test_admission/native.rs", "linux_test_admission/native/_f3_probe.rs"),
    "closure": ("linux_test_admission/native/closure.rs", "linux_test_admission/native/closure/_f3_probe.rs"),
    "custody": (
        "linux_test_admission/owner_custody/native.rs",
        "linux_test_admission/owner_custody/native/_f3_probe.rs",
    ),
    "kvm": ("linux_kvm_paused/native.rs", "linux_kvm_paused/native/_f3_probe.rs"),
    "live": ("linux_test_live/native.rs", "linux_test_live/native/_f3_probe.rs"),
}
UNIX = "std::os::unix::net::UnixStream"

POSITIVE = {
    "vm": "",
    "admission": "",
    "closure": "pub fn _p() { let _ = super::remote::seal_remote_same_boot; }\n",
    "custody": f"pub fn _p(a: &{UNIX}, r: &{UNIX}) {{ let _ = super::installed::ServiceAuthority::connect(a, r); }}\n",
    "kvm": (
        "pub(in crate::vm) fn _p<E: super::InstalledQualifier, H: crate::vm::linux_kvm_worker::SupervisorQualifierHost>(\n"
        "    h: H,\n) -> Result<super::installed::OpaqueHost<H>, crate::vm::linux_kvm_worker::Error> {\n"
        "    let _ = super::installed::open_installed::<E>;\n    super::installed::OpaqueHost::new(h)\n}\n"
    ),
    "live": (
        "pub(in crate::vm) fn _p(e: &super::public_effect::PublicEffects) -> super::public_effect::PublicEffects {\n"
        "    let _ = super::public_effect::EffectKind::Stop;\n    e.clone()\n}\n"
    ),
}
# Name-resolution privacy runs before the privacy pass, so these batch separately.
RESOLVE = {
    "vm": [
        ("closure_private_to_native", {"E0603"}, "closure",
         "use crate::vm::linux_test_admission::native::closure::remote as _A1;"),
        ("installed_custody_private", {"E0603"}, "native",
         "use crate::vm::linux_test_admission::owner_custody::native::installed as _A2;"),
        ("grant_registry_unreachable", {"E0603", "E0432", "E0433"}, "grants",
         "use crate::service::linux_test_installed::grants::GrantRegistry as _A3;"),
    ],
    "admission": [
        ("remote_mod_private", {"E0603"}, "remote", "use super::closure::remote as _B1;"),
        ("seal_unreachable_from_native", {"E0603"}, "remote",
         "use super::closure::remote::seal_remote_same_boot as _B2;"),
    ],
    "custody": [
        ("authority_channel_private", {"E0603"}, "Channel", "use super::installed::Channel as _C1;"),
    ],
    "live": [
        ("inflight_token_private", {"E0603"}, "InFlight", "use super::public_effect::InFlight as _E1;"),
    ],
}
PRIVACY = {
    "custody": [
        ("producer_test_roots_restricted", {"E0624"}, "with_roots",
         "pub fn _c2(p: std::fs::File, c: std::fs::File, a: super::installed::ServiceAuthority) "
         "{ let _ = super::installed::ProcChildProducers::with_roots(p, c, a, \"\"); }"),
    ],
    "kvm": [
        ("opaque_handle_fields_private", {"E0451"}, "slot: 1", {"E0451"},
         "pub fn _d1(r: super::installed::Ref) -> super::installed::Ref { super::installed::Ref { slot: 1, ..r } }"),
    ],
    "live": [
        ("grant_table_field_private", {"E0616"}, "0", "pub fn _e2(p: super::public_effect::PublicEffects) { let _ = p.0; }"),
    ],
}


@unittest.skipUnless(H.IS_LINUX_X64, "the F-3a seams are compiled only for Linux x86_64")
class LinuxF3CapabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import json, tempfile

        cls._tmp = tempfile.TemporaryDirectory(prefix="arx-f3-probe-")
        scratch = Path(cls._tmp.name)
        H._copy_tracked(ROOT, scratch)
        cls.lib_rs = scratch / "crates" / "arxd" / "src" / "lib.rs"
        cls.probes = {}
        for key, (parent, probe) in SITES.items():
            parent_file = scratch / SRC / parent
            parent_file.write_text(parent_file.read_text(encoding="utf-8") + "\nmod _f3_probe;\n", encoding="utf-8")
            cls.probes[key] = scratch / SRC / probe
        cls.out_dir = scratch / "out"
        cls.out_dir.mkdir()
        wrapper_py = scratch / "capture.py"
        wrapper_py.write_text(H.WRAPPER_PY, encoding="utf-8")
        wrapper = scratch / "capture.sh"
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -B "{wrapper_py}" "$@"\n', encoding="utf-8")
        wrapper.chmod(0o700)
        capture_json = scratch / "captured.json"
        env = {k: os.environ[k] for k in H.ALLOWED_ENV if k in os.environ}
        env.update({"RUSTC_WORKSPACE_WRAPPER": str(wrapper), "ARX_CAPTURE_JSON": str(capture_json), "CARGO_INCREMENTAL": "0"})
        proc = subprocess.run(
            ["cargo", "rustc", "--locked", "--jobs", "1", "-p", "arxd", "--lib", "--", "--emit=metadata"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0 or not capture_json.is_file():
            raise RuntimeError(f"failed to capture arxd rustc invocation:\n{proc.stderr}")
        data = json.loads(capture_json.read_text(encoding="utf-8"))
        if set(data["env"]) - H.ALLOWED_ENV:
            raise RuntimeError(f"unexpected non-allowlisted env keys: {set(data['env']) - H.ALLOWED_ENV}")
        cls.rustc_cmd, cls.rustc_env = H._build_rustc_cmd(data["argv"], cls.lib_rs, cls.out_dir), data["env"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _compile(self, sources: dict) -> tuple[int, list[dict]]:
        for key, path in self.probes.items():
            path.write_text(sources.get(key, ""), encoding="utf-8")
        proc = subprocess.run(self.rustc_cmd, cwd=ROOT, env=self.rustc_env, capture_output=True, text=True, check=False)
        return proc.returncode, H._parse_errors(proc.stderr)

    def _site(self, diag: dict) -> str | None:
        files = {f.replace("\\", "/") for f in diag["files"]}
        for key, (_, probe) in SITES.items():
            if files and all(f.endswith(probe) for f in files):
                return key
        return None

    def _assert_negative(self, batch: dict) -> None:
        sources = {key: "\n".join(case[-1] for case in cases) + "\n" for key, cases in batch.items()}
        status, errs = self._compile(sources)
        self.assertNotEqual(status, 0, "negative batch unexpectedly compiled")
        self.assertTrue(errs, "negative batch failed without structured diagnostics")
        for d in errs:
            self.assertIsNotNone(self._site(d), f"error outside the probes: {d}")
        matched: set[int] = set()
        for key, cases in batch.items():
            for line_no, case in enumerate(cases, start=1):
                name, codes, span = case[0], case[1], case[2]
                extra = case[3] if len(case) == 5 else set()
                with self.subTest(case=name):
                    hits = [
                        i for i, d in enumerate(errs)
                        if self._site(d) == key and d["code"] in codes and d["lines"] == {line_no} and span in d["spans"]
                    ]
                    self.assertTrue(hits, f"{name} ({key}:{line_no}): expected {codes} span {span!r}, got {errs}")
                    matched.update(hits)
                    matched.update(
                        i for i, d in enumerate(errs)
                        if self._site(d) == key and d["code"] in extra and d["lines"] == {line_no}
                    )
        self.assertEqual([d for i, d in enumerate(errs) if i not in matched], [], "unexpected extra compiler errors")

    def test_positive_owning_scopes_reach_their_seams(self) -> None:
        self.assertEqual(self._compile(POSITIVE), (0, []))

    def test_negative_private_modules_and_unreachable_registry(self) -> None:
        self._assert_negative(RESOLVE)

    def test_negative_restricted_constructors_and_private_token_fields(self) -> None:
        self._assert_negative(PRIVACY)


if __name__ == "__main__":
    unittest.main()
