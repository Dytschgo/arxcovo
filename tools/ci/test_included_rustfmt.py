from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


main = runpy.run_path(str(Path(__file__).with_name("check-included-rustfmt.py")))["main"]


class IncludedRustfmtTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch("pathlib.Path.cwd", return_value=self.root))
        self.rustfmt = self.enterContext(patch("subprocess.run"))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(redirect_stderr(io.StringIO()))

    def write(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def test_resolves_deduplicates_and_checks_targets_in_one_invocation(self):
        self.write("crates/another-crate/Cargo.toml", '[package]\nname = "another-crate"\n')
        self.write("crates/another-crate/src/lib.rs", '''
// include!("ignored.rs");
/* /* nested */ include!("also-ignored.rs"); */
const EXAMPLE: &str = r#"include!("example.rs")"#;
#[cfg(test)]
include /* keep scanning */ ! (
    concat!(env!("CARGO_MANIFEST_DIR"), "/src/first.rs",)
);
include! { "first.rs" }
''')
        self.write("crates/another-crate/src/first.rs", 'include!(r#"../../../support/second.rs"#);\n')
        self.write("support/second.rs", r'include!("third\u{2e}rs");' + "\n")
        self.write("support/third.rs", "fn third() {}\n")
        self.rustfmt.return_value.returncode = 1

        self.assertEqual(main(), 1)
        self.rustfmt.assert_called_once_with([
            "rustfmt", "--edition", "2024", "--check", "--",
            "crates/another-crate/src/first.rs", "support/second.rs", "support/third.rs",
        ])
        self.assertIn("Checking 3 Rust include! targets with rustfmt", self.stdout.getvalue())

    def test_missing_and_unhandled_targets_fail_before_rustfmt(self):
        source = "crates/another-crate/src/lib.rs"
        for invocation, message in [
            ('include!("missing.rs");\n', "missing.rs"),
            ('include!(env!("OUT_DIR"));\n', "unsupported path expression"),
        ]:
            with self.subTest(invocation=invocation):
                self.write(source, invocation)
                self.stderr.seek(0)
                self.stderr.truncate()
                self.assertEqual(main(), 1)
                self.assertIn("lib.rs:1: cannot resolve include!:", self.stderr.getvalue())
                self.assertIn(message, self.stderr.getvalue())
        self.rustfmt.assert_not_called()
