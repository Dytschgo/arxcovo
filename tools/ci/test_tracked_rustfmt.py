from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


checker = runpy.run_path(str(Path(__file__).with_name("check-tracked-rustfmt.py")))


class TrackedRustfmtTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.write("Cargo.toml", '[workspace]\nresolver = "3"\nmembers = ["crates/demo"]\n')
        self.write_manifest("2024")
        self.write("crates/demo/src/lib.rs", "pub fn demo() {}\n")
        subprocess.run(["git", "init", "--quiet"], cwd=self.root, check=True)
        self.enterContext(patch("pathlib.Path.cwd", return_value=self.root))
        run = subprocess.run
        self.rustfmt = Mock()
        self.enterContext(patch("subprocess.run", side_effect=lambda args, **kwargs: (
            self.rustfmt(args, **kwargs) if args[0] == "rustfmt" else run(args, **kwargs)
        )))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(redirect_stderr(io.StringIO()))

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def write_manifest(self, edition):
        self.write("crates/demo/Cargo.toml", f'[package]\nname = "demo"\nversion = "0.1.0"\nedition = "{edition}"\n')

    def stage(self):
        subprocess.run(["git", "-c", "core.autocrlf=false", "add", "--all"], cwd=self.root, check=True)

    def test_tracked_fragment_is_checked_and_rustfmt_failure_propagates(self):
        name = "crates/fixtures/deep/nested fragment.rs"
        self.write(name, "pub fn   drifted( ) {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 1
        self.assertEqual(checker["main"](), 1)
        self.rustfmt.assert_called_once_with(
            [*checker["RUSTFMT"], "crates/demo/src/lib.rs", name], cwd=self.root,
        )

    def test_only_tracked_sources_outside_vendor_are_checked(self):
        tool = "tools/scratch/tool.rs"
        self.write(tool, "fn main() {}\n")
        self.write("vendor/dependency/src/lib.rs", "#[not valid standalone Rust\n")
        self.stage()
        self.write("crates/demo/src/untracked.rs", "pub fn   drifted( ) {}\n")
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.rustfmt.assert_called_once_with(
            [*checker["RUSTFMT"], "crates/demo/src/lib.rs", tool], cwd=self.root,
        )

    def test_rejects_workspace_package_with_a_different_edition(self):
        self.write_manifest("2021")
        self.stage()
        self.assertEqual(checker["main"](), 1)
        self.assertIn("demo uses edition 2021; expected 2024", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_windows_command_limit_accounts_for_quoted_paths(self):
        files = ["crates/name with space/a.rs", "crates/name with space/b.rs"]
        prefix = checker["RUSTFMT"]
        limit = len(subprocess.list2cmdline([*prefix, *files])) - 1
        self.assertEqual(list(checker["windows_batches"](files, limit)), [[files[0]], [files[1]]])
