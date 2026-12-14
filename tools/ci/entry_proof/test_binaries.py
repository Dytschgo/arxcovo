"""The static build and `verify_entry` gate wiring for both guest binaries."""

import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binaries  # noqa: E402
import rootfs  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("verify_entry_cli", ROOT / "tools/ci/entry_verify/verify_entry.py")
verify_entry = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = verify_entry  # dataclasses resolve their module.
_spec.loader.exec_module(verify_entry)


class Gates(unittest.TestCase):
    def parse(self, gates):
        argv = binaries.verify_command("/usr/bin/python3", Path("/job/arxd.image"), Path("/usr/bin/objdump"), gates)
        self.assertEqual(argv[:4], ["/usr/bin/python3", "-I", "-B", str(binaries.VERIFIER)])
        return verify_entry.build_parser().parse_args(argv[4:]), argv

    def test_arxd_is_audited_with_its_three_role_gates(self):
        self.assertEqual(binaries.ARXD_GATES, (
            ("arx_gated_service_run", "arx_role_gate_service_run", 1),
            ("arx_gated_stop_cleanup", "arx_role_gate_stop_cleanup", 2),
            ("arx_gated_b1_actor", "arx_role_gate_b1_actor", 4)))
        args, _ = self.parse(binaries.ARXD_GATES)
        self.assertEqual(args.allow_gate_write_symbol, "ARX_ENTRY_ROLE_GATE")
        self.assertEqual(args.gated_symbol, ["arx_gated_service_run", "arx_gated_stop_cleanup", "arx_gated_b1_actor"])
        gates = verify_entry.parse_role_gates(args.role_gate)
        self.assertEqual(sorted(gates), ["arx_gated_b1_actor", "arx_gated_service_run", "arx_gated_stop_cleanup"])
        self.assertEqual(args.role_gate, ["arx_gated_service_run=arx_role_gate_service_run:1",
                                          "arx_gated_stop_cleanup=arx_role_gate_stop_cleanup:2",
                                          "arx_gated_b1_actor=arx_role_gate_b1_actor:4"])
        self.assertEqual((args.entry_symbol, args.handoff_symbol, args.entry_section),
                         ("_arx_entry", "_start", ".text.arx_entry"))
        self.assertEqual(args.objdump, str(Path("/usr/bin/objdump")))
        self.assertIsNone(args.disassembly)

    def test_attestor_is_audited_with_role_three(self):
        args, _ = self.parse(binaries.B1_GATES)
        self.assertEqual(args.gated_symbol, ["arx_b1_role3_entry"])
        self.assertEqual(args.role_gate, ["arx_b1_role3_entry=arx_role_gate_b1_main:3"])

    def test_gate_tokens_must_be_distinct(self):
        with self.assertRaises(ValueError):
            binaries.gate_arguments((("a", "b", 1), ("c", "d", 1)))
        with self.assertRaises(ValueError):
            binaries.gate_arguments(())

    def test_ci_attestor_step_uses_the_same_gate(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
        target, caller, token = binaries.B1_GATES[0]
        self.assertIn(f"--gated-symbol {target} --role-gate {target}={caller}:{token}", ci)


class Build(unittest.TestCase):
    def test_one_locked_offline_release_musl_build_of_both_binaries(self):
        argv = binaries.build_command("cargo")
        self.assertEqual(argv, ["cargo", "build", "--locked", "--offline", "--release", "--target",
                                "x86_64-unknown-linux-musl", "--package", "arxd", "--bin", "arxd",
                                "--package", "arxcovo-b1", "--bin", "arxcovo-b1", "--message-format=json"])
        self.assertEqual(binaries.TARGET, "x86_64-unknown-linux-musl")

    def test_driver_is_std_only_static_musl(self):
        argv = binaries.driver_command("rustc", Path("/job/entry-driver"))
        self.assertEqual(argv[0], "rustc")
        self.assertEqual(argv[-1], str(binaries.DRIVER_SOURCE))
        self.assertIn("x86_64-unknown-linux-musl", argv)
        self.assertNotIn("--extern", argv)
        self.assertTrue(binaries.DRIVER_SOURCE.is_file())

    def artifacts(self, release):
        metadata = {"workspace_members": ["arxd-id", "b1-id"], "packages": [
            {"name": "arxd", "id": "arxd-id", "source": None,
             "manifest_path": str(ROOT / "crates/arxd/Cargo.toml")},
            {"name": "arxcovo-b1", "id": "b1-id", "source": None,
             "manifest_path": str(ROOT / "crates/arxcovo-b1/Cargo.toml")},
        ]}

        def artifact(package, name, test=False, opt="3"):
            exe = str(release / name)
            return {"reason": "compiler-artifact", "package_id": package, "executable": exe,
                    "filenames": [exe], "target": {"name": name, "kind": ["bin"]},
                    "profile": {"test": test, "opt_level": opt}}

        messages = [artifact("arxd-id", "arxd"), artifact("b1-id", "arxcovo-b1"),
                    {"reason": "build-finished", "success": True}]
        return metadata, messages, artifact

    def test_selects_exactly_the_two_release_executables(self):
        release = Path("/job/target/x86_64-unknown-linux-musl/release")
        metadata, messages, _ = self.artifacts(release)
        self.assertEqual(binaries.artifacts(metadata, messages, release),
                         {"arxd": release / "arxd", "arxcovo-b1": release / "arxcovo-b1"})

    def test_refuses_test_profiles_foreign_paths_and_failed_builds(self):
        release = Path("/job/target/x86_64-unknown-linux-musl/release")
        metadata, messages, artifact = self.artifacts(release)
        for bad in ([artifact("arxd-id", "arxd", test=True), messages[1], messages[2]],
                    [artifact("arxd-id", "arxd", opt="0"), messages[1], messages[2]],
                    [messages[0], messages[2]],
                    [messages[0], messages[0], messages[1], messages[2]],
                    messages[:2] + [{"reason": "build-finished", "success": False}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                binaries.artifacts(metadata, bad, release)
        with self.assertRaises(ValueError):
            binaries.artifacts(metadata, messages, Path("/elsewhere"))
        foreign = {**metadata, "packages": [{**metadata["packages"][0], "source": "registry"},
                                            metadata["packages"][1]]}
        with self.assertRaises(ValueError):
            binaries.artifacts(foreign, messages, release)

    def test_guest_paths_match_the_unit(self):
        unit = rootfs.units()[rootfs.UNIT].decode("ascii")
        self.assertIn(f"/{rootfs.ARXD} service run --unit-abi=d2-1", unit)
        self.assertEqual(rootfs.ARXD, "usr/local/libexec/arxcovo/arxd")
        self.assertEqual(rootfs.B1, "usr/local/libexec/arxcovo/arxcovo-b1")


if __name__ == "__main__":
    unittest.main()
