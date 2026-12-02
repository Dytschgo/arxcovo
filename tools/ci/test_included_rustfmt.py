from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


main = runpy.run_path(str(Path(__file__).with_name("check-included-rustfmt.py")))["main"]


class IncludedRustfmtTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.crate("fixture-root", "")
        self.workspace("fixture-root")
        self.enterContext(patch("pathlib.Path.cwd", return_value=self.root))
        run = subprocess.run
        self.rustfmt = Mock()
        self.enterContext(patch("subprocess.run", side_effect=lambda args, **kwargs: (
            self.rustfmt(args, **kwargs) if args[0] == "rustfmt" else run(args, **kwargs)
        )))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(redirect_stderr(io.StringIO()))

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def crate(self, name, source):
        self.write(f"crates/{name}/Cargo.toml", f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n')
        self.write(f"crates/{name}/src/lib.rs", source)

    def workspace(self, *members):
        self.write("Cargo.toml", f'[workspace]\nresolver = "3"\nmembers = {json.dumps([f"crates/{member}" for member in members])}\n')

    def test_resolves_deduplicates_and_checks_targets_in_one_invocation(self):
        self.write("crates/another-crate/Cargo.toml", '[package]\nname = "another-crate"\n')
        self.write("crates/another-crate/src/lib.rs", '''
// include!("ignored.rs");
/* /* nested */ include!("also-ignored.rs"); */
const EXAMPLE: &str = r#"include!("example.rs")"#;
#[cfg(test)]
include /* keep scanning */ ! (
    concat!(env!("CARGO_MANIFEST_DIR"), "/src/first.inc",)
);
include! { "first.inc" }
const TEXT: &str = include_str!("irrelevant.txt");
const BYTES: &[u8] = include_bytes!("irrelevant.bin");
''')
        self.write("crates/another-crate/src/first.inc", 'include!(r#"../../../support/second.rs"#);\n')
        self.write("support/second.rs", r'include!("third\u{2e}rs");' + "\n")
        self.write("support/third.rs", "fn third() {}\n")
        self.rustfmt.return_value.returncode = 1

        self.assertEqual(main(), 1)
        self.rustfmt.assert_called_once_with([
            "rustfmt", "--edition", "2024", "--check", "--",
            "crates/another-crate/src/first.inc", "support/second.rs", "support/third.rs",
        ])
        self.assertIn("Checking 3 Rust include! targets with rustfmt", self.stdout.getvalue())

    def test_shared_fragment_uses_each_compiling_crate(self):
        self.workspace("alpha", "beta")
        for crate in ("alpha", "beta"):
            self.crate(crate, 'include!("../../support/shared.rs");\n')
            self.write(f"crates/{crate}/src/compiled.inc", "fn compiled() {}\n")
        self.write("crates/support/Cargo.toml", '[package]\nname = "support"\n')
        self.write("crates/support/shared.rs", 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/compiled.inc"));\n')
        self.rustfmt.return_value.returncode = 0

        self.assertEqual(main(), 0, self.stderr.getvalue())
        self.rustfmt.assert_called_once_with([
            "rustfmt", "--edition", "2024", "--check", "--",
            "crates/alpha/src/compiled.inc", "crates/beta/src/compiled.inc", "crates/support/shared.rs",
        ])

    def test_included_cargo_target_also_uses_its_own_crate(self):
        self.workspace("alpha", "beta")
        self.crate("alpha", 'include!("../../beta/src/lib.rs");\n')
        self.crate("beta", 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/compiled.inc"));\n')
        self.write("crates/alpha/src/compiled.inc", "pub fn alpha() {}\n")
        self.write("crates/beta/src/compiled.inc", "pub fn   beta( ) {}\n")
        self.rustfmt.return_value.returncode = 1

        self.assertEqual(main(), 1, self.stderr.getvalue())
        self.rustfmt.assert_called_once_with([
            "rustfmt", "--edition", "2024", "--check", "--",
            "crates/alpha/src/compiled.inc", "crates/beta/src/compiled.inc", "crates/beta/src/lib.rs",
        ])

    def test_cyclic_chain_without_a_compiling_root_is_ambiguous(self):
        self.write("crates/another-crate/src/a.rs", 'include!("b.inc");\n')
        self.write("crates/another-crate/src/b.inc", 'include!("a.rs");\n')
        self.assertEqual(main(), 1)
        self.assertIn("a.rs: ambiguous include! chain has no compiling root", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_cyclic_chain_with_a_declared_root_fails(self):
        self.workspace("demo")
        self.crate("demo", 'include!("loop.inc");\n')
        self.write("crates/demo/src/loop.inc", 'include!("lib.rs");\n')
        self.assertEqual(main(), 1)
        self.assertIn("lib.rs: cyclic include! chain", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_missing_and_unhandled_targets_fail_before_rustfmt(self):
        self.write("crates/Cargo.toml", "[workspace]\n")
        source = "crates/another-crate/src/lib.rs"
        for invocation, message in [
            ('include!("missing.rs");\n', "missing.rs"),
            ('include!(env!("OUT_DIR"));\n', "unsupported path expression"),
            ('include!(concat!(env!("CARGO_MANIFEST_DIR"), "/file.rs"));\n', "cannot determine the compiling crate"),
        ]:
            with self.subTest(invocation=invocation):
                self.write(source, invocation)
                self.stderr.seek(0)
                self.stderr.truncate()
                self.assertEqual(main(), 1)
                self.assertIn("lib.rs:1: cannot resolve include!:", self.stderr.getvalue())
                self.assertIn(message, self.stderr.getvalue())
        self.rustfmt.assert_not_called()
