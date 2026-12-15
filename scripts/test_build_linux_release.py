"""Offline tests for build-linux-release.py. Never runs Cargo or the verifier."""
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import tempfile
import tomllib
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "build_linux_release", Path(__file__).with_name("build-linux-release.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

REPO = Path(__file__).resolve().parents[1]
# The Rust parser's canonical fixture (`Manifest::parse` and `render`).
CANONICAL = REPO / "crates/arxd/src/service/release_manifest/canonical.sha256"
STALE = {"ARXCOVO_RELEASE": "1", "ARXCOVO_B1_SHA256": "a" * 64,
         "ARXCOVO_LOOKUP_SHA256": "b" * 64}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image(binary, env):
    """Fake build output; stage 2 content depends on the injected digests."""
    pins = ",".join(env.get(name, "-") for name in release.RELEASE_VARS)
    return f"\x7fELF {binary} {pins}\n".encode()


class FakeRunner:
    def __init__(self, target_dir, fail=None, no_artifact=None):
        self.target_dir = Path(target_dir)
        self.calls = []
        self.fail = fail
        self.no_artifact = no_artifact

    def __call__(self, stage, command, env):
        command = [str(part) for part in command]
        self.calls.append((stage, command, dict(env)))
        if self.fail is not None and self.fail in stage:
            raise release.RunError(f"{stage} exited with status 101")
        if command[:2] == ["cargo", "build"]:
            binary = command[command.index("--bin") + 1]
            triple = command[command.index("--target") + 1]
            if binary == self.no_artifact:
                return
            path = self.target_dir / triple / "release" / binary
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(image(binary, env))

    def cargo(self):
        return [(command, env) for _, command, env in self.calls if command[0] == "cargo"]

    def audits(self):
        return [(command, env) for _, command, env in self.calls
                if str(release.ENTRY_VERIFIER[-1]) in command]


def manifest(crate):
    return tomllib.loads((REPO / "crates" / crate / "Cargo.toml").read_text(encoding="utf-8"))


def build_dependencies(package):
    """All direct normal and build dependencies, including target tables."""
    for table in (package, *package.get("target", {}).values()):
        for section in ("dependencies", "build-dependencies"):
            for name, spec in table.get(section, {}).items():
                yield name, spec if isinstance(spec, dict) else {"version": spec}


def assert_lookup_disables_arxd_defaults(lookup):
    """Require `arx-lookup` to depend on `arxd` only on Linux with defaults off."""
    if lookup.get("features", {}).get("default", []) != []:
        raise AssertionError("arx-lookup must not enable default features")
    for section in ("dependencies", "build-dependencies", "build_dependencies"):
        if lookup.get(section):
            raise AssertionError(f"unexpected top-level {section} in arx-lookup")
    targets = lookup.get("target", {})
    linux_key = 'cfg(target_os = "linux")'
    if set(targets.keys()) != {linux_key}:
        raise AssertionError(f"arx-lookup target tables drifted: {sorted(targets)}")
    linux = targets[linux_key]
    for section in ("build-dependencies", "build_dependencies"):
        if linux.get(section):
            raise AssertionError(f"unexpected Linux {section} in arx-lookup")
    deps = linux.get("dependencies", {})
    if set(deps.keys()) != {"arxd", "rustix"}:
        raise AssertionError(f"arx-lookup Linux dependencies drifted: {sorted(deps)}")
    for name, raw in deps.items():
        spec = raw if isinstance(raw, dict) else {"version": raw}
        pkg = spec.get("package", name)
        if pkg != name:
            raise AssertionError(f"renamed dependency {name!r} -> {pkg!r} is forbidden")
        if pkg == "arxd" and spec != {"path": "../arxd", "default-features": False}:
            raise AssertionError(f"arx-lookup arxd dependency must disable defaults: {spec!r}")


class LookupDependencyTests(unittest.TestCase):
    def test_release_lookup_disables_arxd_defaults(self):
        assert_lookup_disables_arxd_defaults(manifest("arx-lookup"))

    def test_renamed_or_non_linux_arxd_dependency_is_rejected(self):
        base = manifest("arx-lookup")
        rustix_spec = base["target"]['cfg(target_os = "linux")']["dependencies"]["rustix"]
        mutants = (
            {"target": {'cfg(target_os = "linux")': {"dependencies": {
                "daemon": {"package": "arxd", "path": "../arxd"}, "rustix": rustix_spec}}}},
            {"target": {'cfg(target_os = "linux")': {"dependencies": {
                "daemon": {"package": "arxd", "path": "../arxd", "default-features": False},
                "rustix": rustix_spec}}}},
            {"target": {'cfg(target_os = "linux")': {"dependencies": {
                "arxd": {"path": "../arxd"}, "rustix": rustix_spec}}}},
            {"target": {'cfg(target_os = "linux")': {"dependencies": {
                "arxd": {"path": "../arxd", "default-features": False, "features": ["full"]},
                "rustix": rustix_spec}}}},
            {"target": {'cfg(windows)': {"dependencies": {
                "arxd": {"path": "../arxd", "default-features": False}, "rustix": rustix_spec}}}},
        )
        for idx, mutant in enumerate(mutants):
            with self.subTest(mutant=idx):
                with self.assertRaises(AssertionError):
                    assert_lookup_disables_arxd_defaults(mutant)

    def test_lookup_build_has_only_its_four_arxd_dependencies(self):
        # Cargo activates optional dependencies through features. The lookup
        # edge above requests none, so only unconditional entries can build.
        # Inspect every target table so this works on a fresh offline checkout.
        daemon = manifest("arxd")
        self.assertEqual(daemon["features"]["default"], ["full"])
        required = {spec.get("package", name) for name, spec in build_dependencies(daemon)
                    if not spec.get("optional", False)}
        self.assertEqual(required, {"libc", "rustix", "serde_json", "sha2"})


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "target"
        self.out = self.root / "out"
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.environ = {"PATH": "/usr/bin", "TMP": str(self.tmp), "TEMP": str(self.tmp),
                        "CARGO_HOME": str(self.root / "cargo-home"), **STALE,
                        release.MUSL_CC: "/caller/musl-gcc"}

    def build(self, runner=None, **kwargs):
        runner = runner or FakeRunner(self.target)
        options = {"out_dir": str(self.out), "target_dir": str(self.target),
                   "environ": self.environ, "musl_cc": "/usr/bin/musl-gcc", **kwargs}
        with patch.object(release, "run", runner), redirect_stdout(io.StringIO()):
            digests = release.build_release(**options)
        return runner, digests


class StageEnvironment(Fixture):
    def test_exact_build_order_and_commands(self):
        runner, _ = self.build()
        cargo = [command for command, _ in runner.cargo()]
        self.assertEqual(cargo, [
            ["cargo", "build", "--locked", "--release", "--package", "arxcovo-b1",
             "--bin", "arxcovo-b1", "--target", "x86_64-unknown-linux-musl"],
            ["cargo", "build", "--locked", "--release", "--package", "arx-lookup",
             "--bin", "arx-lookup", "--target", "x86_64-unknown-linux-gnu"],
            ["cargo", "build", "--locked", "--release", "--package", "arxd",
             "--bin", "arxd", "--target", "x86_64-unknown-linux-musl"],
        ])
        stages = [stage for stage, _, _ in runner.calls]
        self.assertEqual(stages, [
            "stage 1 arxcovo-b1 SQLite override preflight", "stage 1 arxcovo-b1",
            "stage 1 arx-lookup SQLite override preflight", "stage 1 arx-lookup",
            "stage 2 arxd SQLite override preflight", "stage 2 arxd",
            "arxcovo-b1 pre-relocation entry audit", "arxd pre-relocation entry audit",
        ])

    def test_stage1_strips_every_release_variable(self):
        runner, _ = self.build()
        stage1 = [env for stage, _, env in runner.calls if stage.startswith("stage 1")]
        self.assertEqual(len(stage1), 4)
        for env in stage1:
            for name in release.RELEASE_VARS:
                self.assertNotIn(name, env)
        for _, env in runner.audits():
            for name in release.RELEASE_VARS:
                self.assertNotIn(name, env)

    def test_stage2_injects_exactly_the_stage1_digests(self):
        runner, digests = self.build()
        (_, b1_env), (_, lookup_env), (_, arxd_env) = runner.cargo()
        b1 = sha(image("arxcovo-b1", b1_env))
        lookup = sha(image("arx-lookup", lookup_env))
        self.assertEqual((digests["arxcovo-b1"], digests["arx-lookup"]), (b1, lookup))
        self.assertEqual({name: arxd_env[name] for name in release.RELEASE_VARS},
                         {"ARXCOVO_RELEASE": "1", "ARXCOVO_B1_SHA256": b1,
                          "ARXCOVO_LOOKUP_SHA256": lookup})
        self.assertNotEqual(b1, STALE["ARXCOVO_B1_SHA256"])
        # Nothing else differs between the stage 1 and stage 2 Cargo environments.
        strip = lambda env: {k: v for k, v in env.items() if k not in release.RELEASE_VARS}
        self.assertEqual(strip(arxd_env), strip(b1_env))
        self.assertEqual(digests["arxd"], sha(image("arxd", arxd_env)))

    def test_caller_environment_is_kept_and_musl_cc_reaches_only_cargo(self):
        runner, _ = self.build()
        for stage, command, env in runner.calls:
            self.assertEqual(env["PATH"], "/usr/bin")
            self.assertEqual(env["TMP"], str(self.tmp))
            self.assertEqual(env["CARGO_HOME"], str(self.root / "cargo-home"))
            self.assertEqual(env["CARGO_TARGET_DIR"], str(self.target))
            if command[0] == "cargo":
                self.assertEqual(env[release.MUSL_CC], "/usr/bin/musl-gcc", stage)
            else:
                # The SQLite static preflight refuses any CC_* override.
                self.assertNotIn(release.MUSL_CC, env, stage)

    def test_caller_musl_cc_is_the_default_compiler(self):
        runner, _ = self.build(musl_cc=None)
        for command, env in runner.cargo():
            self.assertEqual(env[release.MUSL_CC], "/caller/musl-gcc")

    def test_offline_is_passed_to_every_build(self):
        runner, _ = self.build(offline=True)
        for command, _ in runner.cargo():
            self.assertEqual(command[2:4], ["--locked", "--offline"])

    def test_entry_audits_use_the_staged_images_and_role_gates(self):
        runner, _ = self.build(objdump="/usr/bin/objdump")
        (b1, _), (arxd, _) = runner.audits()
        self.assertEqual(b1[4:], [
            str(self.out / "arxcovo-b1"), "--allow-gate-write-symbol", "ARX_ENTRY_ROLE_GATE",
            "--gated-symbol", "arx_b1_role3_entry",
            "--role-gate", "arx_b1_role3_entry=arx_role_gate_b1_main:3",
            "--objdump", "/usr/bin/objdump"])
        self.assertEqual(arxd[4:], [
            str(self.out / "arxd"), "--allow-gate-write-symbol", "ARX_ENTRY_ROLE_GATE",
            "--gated-symbol", "arx_gated_service_run",
            "--role-gate", "arx_gated_service_run=arx_role_gate_service_run:1",
            "--gated-symbol", "arx_gated_stop_cleanup",
            "--role-gate", "arx_gated_stop_cleanup=arx_role_gate_stop_cleanup:2",
            "--gated-symbol", "arx_gated_b1_actor",
            "--role-gate", "arx_gated_b1_actor=arx_role_gate_b1_actor:4",
            "--objdump", "/usr/bin/objdump"])
        self.assertEqual(b1[:4], [str(part) for part in release.ENTRY_VERIFIER])


class Manifest(Fixture):
    def test_writes_canonical_manifest_and_binaries(self):
        _, digests = self.build()
        text = (self.out / release.MANIFEST).read_bytes()
        self.assertEqual(text, "".join(
            f"{digests[name]}  {name}\n" for name in ("arxcovo-b1", "arx-lookup", "arxd")
        ).encode())
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ["arx-lookup", "arxcovo-b1", "arxd", "release.sha256"])
        for name in release.ORDER:
            self.assertEqual(sha((self.out / name).read_bytes()), digests[name])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE((self.out / release.MANIFEST).stat().st_mode), 0o644)
            for name in release.ORDER:
                self.assertEqual(stat.S_IMODE((self.out / name).stat().st_mode), 0o755)

    def test_matches_the_rust_parser_fixture(self):
        digests = {name: sha(name.encode()) for name in release.ORDER}
        self.assertEqual(release.manifest_text(digests).encode(), CANONICAL.read_bytes())

    def test_malformed_digest_or_order_refuses(self):
        good = {name: sha(name.encode()) for name in release.ORDER}
        for name in release.ORDER:
            for bad in (good[name].upper(), good[name][1:], good[name] + "0",
                        "g" + good[name][1:], " " + good[name][1:], None):
                with self.subTest(name=name, bad=bad):
                    with self.assertRaises(release.RunError):
                        release.manifest_text({**good, name: bad})
        with self.assertRaises(release.RunError):
            release.manifest_text(dict(reversed(list(good.items()))))
        with self.assertRaises(release.RunError):
            release.manifest_text({k: good[k] for k in release.ORDER[:2]})
        for b1, lookup in ((good["arxd"].upper(), good["arxd"]), (good["arxd"], ""),
                           (None, good["arxd"]), (good["arxd"], None),
                           (good["arxd"].encode(), good["arxd"]), (good["arxd"], 7)):
            with self.subTest(b1=b1, lookup=lookup), self.assertRaises(release.RunError):
                release.stage2_env({}, b1, lookup)


class FailClosed(Fixture):
    def assert_no_manifest(self):
        self.assertFalse((self.out / release.MANIFEST).exists())

    def test_build_failure_refuses_without_manifest(self):
        for stage in ("stage 1 arxcovo-b1", "stage 1 arx-lookup", "stage 2 arxd",
                      "SQLite override preflight"):
            with self.subTest(stage=stage):
                self.setUp()
                runner = FakeRunner(self.target, fail=stage)
                with self.assertRaises(release.RunError):
                    self.build(runner)
                self.assert_no_manifest()
                if stage.startswith("stage 1"):
                    self.assertNotIn("arxd", [c[-3] for c, _ in runner.cargo()])

    def test_entry_audit_failure_refuses_without_manifest(self):
        for binary in ("arxcovo-b1", "arxd"):
            with self.subTest(binary=binary):
                self.setUp()
                with self.assertRaises(release.RunError):
                    self.build(FakeRunner(self.target, fail=f"{binary} pre-relocation"))
                self.assert_no_manifest()

    def test_missing_artifact_refuses(self):
        for binary in release.ORDER:
            with self.subTest(binary=binary):
                self.setUp()
                with self.assertRaises(release.RunError):
                    self.build(FakeRunner(self.target, no_artifact=binary))
                self.assert_no_manifest()

    def test_run_refuses_non_zero_exit(self):
        class Result:
            returncode = 3
        with patch.object(release.subprocess, "run", return_value=Result()), \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(release.RunError):
                release.run("stage 2 arxd", ["cargo"], {})

    def test_invalid_directories_refuse(self):
        (self.out).mkdir()
        (self.out / "leftover").write_text("x")
        with self.assertRaises(release.RunError):
            self.build()
        for options in ({"out_dir": "relative/out"}, {"target_dir": "relative"},
                        {"target_dir": None}, {"target_dir": ""}):
            with self.subTest(options=options), self.assertRaises(release.RunError):
                self.build(**options)
        for name in release.TEMP_VARS:
            with self.subTest(name=name), self.assertRaises(release.RunError):
                self.build(environ={**self.environ, name: str(self.root / "missing")})
        with self.assertRaises(release.RunError):
            self.build(musl_cc=None, environ={k: v for k, v in self.environ.items()
                                              if k != release.MUSL_CC})

    def test_relative_or_non_string_musl_cc_refuses_before_any_run(self):
        for musl_cc in ("musl-gcc", "bin/musl-gcc", "./musl-gcc", 7):
            with self.subTest(source="argument", musl_cc=musl_cc):
                self.setUp()
                runner = FakeRunner(self.target)
                with self.assertRaises(release.RunError):
                    self.build(runner, musl_cc=musl_cc)
                self.assertEqual(runner.calls, [])
                self.assertFalse(self.out.exists())
        for musl_cc in ("musl-gcc", "bin/musl-gcc"):
            with self.subTest(source="environment", musl_cc=musl_cc):
                self.setUp()
                runner = FakeRunner(self.target)
                with self.assertRaises(release.RunError):
                    self.build(runner, musl_cc=None,
                               environ={**self.environ, release.MUSL_CC: musl_cc})
                self.assertEqual(runner.calls, [])

    def test_empty_existing_out_dir_is_accepted(self):
        self.out.mkdir()
        _, digests = self.build()
        self.assertEqual(set(digests), set(release.ORDER))


if __name__ == "__main__":
    unittest.main()
