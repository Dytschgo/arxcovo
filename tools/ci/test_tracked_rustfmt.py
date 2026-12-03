from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


checker = runpy.run_path(str(Path(__file__).with_name("check-tracked-rustfmt.py")))


@contextmanager
def isolated_git_config():
    """Rebuild GIT_CONFIG_* without empty values so local git accepts the environment."""
    prefix = "GIT_CONFIG_"
    saved = {key: os.environ[key] for key in list(os.environ) if key.startswith(prefix)}
    try:
        for key in saved:
            del os.environ[key]
        count_text = saved.get("GIT_CONFIG_COUNT", "")
        count = int(count_text) if count_text.isdigit() else 0
        pairs = []
        for index in range(count):
            key = saved.get(f"GIT_CONFIG_KEY_{index}")
            value = saved.get(f"GIT_CONFIG_VALUE_{index}")
            if key and value:
                pairs.append((key, value))
        if pairs:
            os.environ["GIT_CONFIG_COUNT"] = str(len(pairs))
            for index, (key, value) in enumerate(pairs):
                os.environ[f"GIT_CONFIG_KEY_{index}"] = key
                os.environ[f"GIT_CONFIG_VALUE_{index}"] = value
        yield
    finally:
        for key in list(os.environ):
            if key.startswith(prefix):
                del os.environ[key]
        os.environ.update(saved)


class TrackedRustfmtTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(isolated_git_config())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.write("Cargo.toml", '[workspace]\nresolver = "3"\nmembers = ["crates/demo"]\n')
        self.write_manifest("2024")
        self.write("crates/demo/src/lib.rs", "pub fn demo() {}\n")
        subprocess.run(["git", "init", "--quiet"], cwd=self.root, check=True)
        self.enterContext(patch("pathlib.Path.cwd", return_value=self.root))
        self.real_run = subprocess.run
        self.rustfmt = Mock()
        self.enterContext(patch("subprocess.run", side_effect=lambda args, **kwargs: (
            self.rustfmt(args, **kwargs) if args[0] == "rustfmt" else self.real_run(args, **kwargs)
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

    def stage_paths(self, *paths):
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "add", "--", *paths],
            cwd=self.root, check=True,
        )

    def formatted_files(self):
        command = self.rustfmt.call_args[0][0]
        return command[len(checker["RUSTFMT"]):]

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

    def test_unformatted_non_rs_fragment_fails_rustfmt_and_formatted_passes(self):
        self.write("crates/demo/src/lib.rs", 'include!("frag.inc");\n')
        self.write("crates/demo/src/frag.inc", "pub fn   drifted( ) {}\n")
        self.stage()

        def run_rustfmt(args, **kwargs):
            completed = self.real_run(
                args, cwd=kwargs.get("cwd"), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if completed.returncode not in (0, 1):
                raise AssertionError(completed.stderr.decode("utf-8", "replace"))
            return completed

        self.rustfmt.side_effect = run_rustfmt
        self.assertEqual(checker["main"](), 1)
        self.write("crates/demo/src/frag.inc", "pub fn drifted() {}\n")
        self.assertEqual(checker["main"](), 0)
        expected = ["crates/demo/src/frag.inc", "crates/demo/src/lib.rs"]
        for call in self.rustfmt.call_args_list:
            self.assertEqual(call.args[0][len(checker["RUSTFMT"]):], expected)

    def test_qualified_nested_and_cyclic_includes_are_deduped(self):
        self.write("crates/demo/src/lib.rs", "\n".join([
            'std::include!("chain.inc");',
            '::std::include!("brace.inc");',
            'core::include!["note.txt"];',
            '::core::include!{"wide.inc"}',
            "",
        ]))
        self.write("crates/demo/src/chain.inc", 'include!("leaf.part");\ninclude!("chain.inc");\n')
        self.write("crates/demo/src/leaf.part", 'include!("chain.inc");\ninclude!("lib.rs");\npub fn leaf() {}\n')
        self.write("crates/demo/src/brace.inc", "pub fn brace() {}\n")
        self.write("crates/demo/src/note.txt", "pub fn note() {}\n")
        self.write("crates/demo/src/wide.inc", "pub fn wide() {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.assertEqual(self.formatted_files(), sorted([
            "crates/demo/src/lib.rs",
            "crates/demo/src/chain.inc",
            "crates/demo/src/leaf.part",
            "crates/demo/src/brace.inc",
            "crates/demo/src/note.txt",
            "crates/demo/src/wide.inc",
        ]))

    def test_manifest_concat_and_relative_paths_are_resolved(self):
        self.write("crates/demo/src/lib.rs", "\n".join([
            'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/frag.inc"));',
            'include!(concat!("nested/", "piece.inc"));',
            'include!(r"sub/foo.txt");',
            'include!("../../../root-frag.inc");',
            "",
        ]))
        self.write("crates/demo/src/frag.inc", "pub fn manifest() {}\n")
        self.write("crates/demo/src/nested/piece.inc", "pub fn piece() {}\n")
        self.write("crates/demo/src/sub/foo.txt", "pub fn foo() {}\n")
        self.write("root-frag.inc", "pub fn root_fragment() {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.assertEqual(self.formatted_files(), sorted([
            "crates/demo/src/lib.rs",
            "crates/demo/src/frag.inc",
            "crates/demo/src/nested/piece.inc",
            "crates/demo/src/sub/foo.txt",
            "root-frag.inc",
        ]))

    def test_non_code_include_text_and_foreign_macros_are_ignored(self):
        self.write("crates/demo/src/data.txt", "not rust\n")
        self.write("crates/demo/src/data.bin", "not rust\n")
        self.write("crates/demo/src/lib.rs", "\n".join([
            "pub fn demo() {}",
            '// include!("fake.inc")',
            "/* /* include!(\"fake.inc\") */ */",
            'let _text = "include!(\\"fake.inc\\")";',
            'let _raw = r#"include!("fake.inc")"#;',
            'let _bytes = b"include!(\\"fake.inc\\")";',
            'let _cstr = c"include!(\\"fake.inc\\")";',
            'let _raw_bytes = br#"include!("fake.inc")"#;',
            'include_str!("data.txt");',
            'include_bytes!("data.bin");',
            'include!(concat!(env!("OUT_DIR"), "/gen.rs"));',
            'helper::include!("missing.inc");',
            "",
        ]))
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.rustfmt.assert_called_once_with(
            [*checker["RUSTFMT"], "crates/demo/src/lib.rs"], cwd=self.root,
        )

    def test_missing_and_untracked_include_fragments_are_refused(self):
        self.write("crates/demo/src/lib.rs", 'include!("missing.inc");\n')
        self.stage()
        self.assertEqual(checker["main"](), 1)
        self.assertIn(
            "include fragment is not a Git-tracked file: crates/demo/src/missing.inc",
            self.stderr.getvalue(),
        )
        self.rustfmt.assert_not_called()

        self.stderr.truncate(0)
        self.stderr.seek(0)
        self.write("crates/demo/src/lib.rs", 'include!("local.inc");\n')
        self.write("crates/demo/src/local.inc", "pub fn local() {}\n")
        self.stage_paths("crates/demo/src/lib.rs")
        self.assertEqual(checker["main"](), 1)
        self.assertIn(
            "include fragment is not a Git-tracked file: crates/demo/src/local.inc",
            self.stderr.getvalue(),
        )
        self.rustfmt.assert_not_called()

    def test_untracked_rs_include_is_left_to_the_tracked_listing(self):
        self.write("crates/demo/src/lib.rs", 'include!("extra.rs");\n')
        self.write("crates/demo/src/extra.rs", "pub fn   drifted( ) {}\n")
        self.stage_paths("Cargo.toml", "crates/demo/Cargo.toml", "crates/demo/src/lib.rs")
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.rustfmt.assert_called_once_with(
            [*checker["RUSTFMT"], "crates/demo/src/lib.rs"], cwd=self.root,
        )

    def test_include_path_escaping_the_repository_is_refused(self):
        outside = self.root.parent / "secret.inc"
        outside.write_text("pub fn secret() {}\n", encoding="utf-8")
        self.addCleanup(outside.unlink, missing_ok=True)
        self.write("top.rs", 'include!(concat!("../", "secret.inc"));\n')
        self.stage()
        self.assertEqual(checker["main"](), 1)
        self.assertIn("include path escapes the repository", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_symlink_or_reparse_include_fragment_is_refused(self):
        self.write("crates/demo/src/lib.rs", 'include!("frag.inc");\n')
        self.write("crates/demo/src/payload.inc", "pub fn payload() {}\n")
        link = self.root / "crates/demo/src/frag.inc"
        try:
            link.symlink_to("payload.inc")
        except OSError:
            self.write("crates/demo/src/frag.inc", "pub fn payload() {}\n")
            real_lstat = Path.lstat
            reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

            def lstat(path):
                info = real_lstat(path)
                if path.name != "frag.inc":
                    return info
                return SimpleNamespace(
                    st_mode=stat.S_IFLNK | 0o777,
                    st_file_attributes=getattr(info, "st_file_attributes", 0) | reparse,
                )

            self.enterContext(patch.object(Path, "lstat", lstat))
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 1)
        self.assertIn("symlink or reparse point", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_empty_git_config_values_are_removed_before_git_runs(self):
        os.environ["GIT_CONFIG_COUNT"] = "2"
        os.environ["GIT_CONFIG_KEY_0"] = "core.autocrlf"
        os.environ["GIT_CONFIG_VALUE_0"] = ""
        os.environ["GIT_CONFIG_KEY_1"] = "core.ignorecase"
        os.environ["GIT_CONFIG_VALUE_1"] = "true"
        with isolated_git_config():
            self.assertEqual(os.environ["GIT_CONFIG_COUNT"], "1")
            self.assertEqual(os.environ["GIT_CONFIG_KEY_0"], "core.ignorecase")
            self.assertEqual(os.environ["GIT_CONFIG_VALUE_0"], "true")
            self.assertNotIn("GIT_CONFIG_KEY_1", os.environ)
            completed = subprocess.run(
                ["git", "rev-parse", "--is-inside-work-tree"],
                cwd=self.root, check=True, stdout=subprocess.PIPE,
            )
        self.assertEqual(completed.stdout.strip(), b"true")

    def mark_reparse(self, name):
        real_lstat = Path.lstat
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        def lstat(path):
            info = real_lstat(path)
            if path.name != name:
                return info
            return SimpleNamespace(
                st_mode=stat.S_IFLNK | 0o777,
                st_file_attributes=getattr(info, "st_file_attributes", 0) | reparse,
            )

        self.enterContext(patch.object(Path, "lstat", lstat))

    def test_lifetimes_chars_and_raw_c_strings_do_not_hide_include(self):
        self.write("crates/demo/src/lib.rs", r"""
fn demo<'a, 'b: 'a>(value: &'a &'b str) -> &'static str {
    'a: loop { break 'a; }
    let _quote = '"';
    let _slash = '\\';
    let _tick = '\'';
    let _hex = '\x22';
    let _uni = '\u{22}';
    let _byte = b'"';
    let _raw_c = cr#"include!("fake.inc")"#;
    include!("frag.inc");
    value
}
""")
        self.write("crates/demo/src/frag.inc", "pub fn frag() {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.assertEqual(self.formatted_files(), [
            "crates/demo/src/frag.inc", "crates/demo/src/lib.rs",
        ])

    def test_qualified_env_and_concat_accept_commas_messages_and_double_slash(self):
        names = [
            "from-std-env.inc",
            "from-root-std-env.inc",
            "from-core-env.inc",
            "from-root-core-env.inc",
            "from-std-concat.inc",
            "from-root-std-concat.inc",
            "from-core-concat.inc",
            "from-root-core-concat.inc",
        ]
        self.write("crates/demo/src/lib.rs", "\n".join([
            'include!(concat!(std::env!("CARGO_MANIFEST_DIR"), "/src/from-std-env.inc"));',
            'include!(concat!(::std::env!("CARGO_MANIFEST_DIR"), "/src/from-root-std-env.inc"));',
            'include!(concat!(core::env!("CARGO_MANIFEST_DIR",), "/src/from-core-env.inc"));',
            'include!(concat!(::core::env!("CARGO_MANIFEST_DIR", "manifest"), "/src/from-root-core-env.inc"));',
            'include!(std::concat!(env!("CARGO_MANIFEST_DIR"), "/src/from-std-concat.inc"));',
            'include!(::std::concat!(env!("CARGO_MANIFEST_DIR"), "/src/from-root-std-concat.inc"));',
            'include!(core::concat!(env!("CARGO_MANIFEST_DIR"), "//src/from-core-concat.inc"));',
            'include!(::core::concat!(env!("CARGO_MANIFEST_DIR"), "//src/from-root-core-concat.inc"));',
            'include!(concat!(std::env!("OUT_DIR"), "/gen.rs"));',
            'include!(concat!(core::env!("OUT_DIR", "missing OUT_DIR"), "/gen.rs"));',
            'include!(concat!(::std::env!("OUT_DIR",), "/gen.rs"));',
            'include!(concat!(::core::env!("OUT_DIR", "missing"), "/also.rs"));',
            "",
        ]))
        for name in names:
            self.write(f"crates/demo/src/{name}", "pub fn fragment() {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.assertEqual(self.formatted_files(), sorted(
            ["crates/demo/src/lib.rs", *(f"crates/demo/src/{name}" for name in names)]
        ))

    def test_string_escapes_are_lazy_and_continuations_skip_blank_lines(self):
        self.write("crates/demo/src/lib.rs", "\n".join([
            r'let _letter = "\u{0000_41}";',
            r'let _bad = "\u{____}";',
            'include!("sub\\\n\n    /real.inc");',
            r'include!("nested\u{0000_2f}leaf.inc");',
            "",
        ]))
        self.write("crates/demo/src/sub/real.inc", "pub fn real() {}\n")
        self.write("crates/demo/src/nested/leaf.inc", "pub fn leaf() {}\n")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 0)
        self.assertEqual(self.formatted_files(), sorted([
            "crates/demo/src/lib.rs",
            "crates/demo/src/sub/real.inc",
            "crates/demo/src/nested/leaf.inc",
        ]))

        self.stderr.truncate(0)
        self.stderr.seek(0)
        self.rustfmt.reset_mock()
        for source in (r'include!("\u{____}");', r'include!("\u{D800}");'):
            self.write("crates/demo/src/lib.rs", source + "\n")
            self.assertEqual(checker["main"](), 1, source)
            self.assertIn("bad unicode escape", self.stderr.getvalue())
            self.rustfmt.assert_not_called()
            self.stderr.truncate(0)
            self.stderr.seek(0)

    def test_parent_reparse_is_refused_before_dotdot_collapse(self):
        self.write("crates/demo/src/lib.rs", 'include!("linkdir/../frag.inc");\n')
        self.write("crates/demo/src/frag.inc", "pub fn frag() {}\n")
        link = self.root / "crates/demo/src/linkdir"
        try:
            link.symlink_to(self.root / "crates" / "demo", target_is_directory=True)
        except OSError:
            link.mkdir()
            self.mark_reparse("linkdir")
        self.stage()
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 1)
        self.assertIn("symlink or reparse point", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_reparse_package_manifest_is_refused(self):
        self.write("crates/demo/src/lib.rs", 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/frag.inc"));\n')
        self.write("crates/demo/src/frag.inc", "pub fn frag() {}\n")
        self.stage()
        self.mark_reparse("Cargo.toml")
        self.rustfmt.return_value.returncode = 0
        self.assertEqual(checker["main"](), 1)
        self.assertIn("symlink or reparse point", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

    def test_absolute_drive_unc_nul_and_dynamic_includes_are_refused(self):
        samples = (
            ('include!("/etc/passwd");\n', "escapes the repository"),
            ('include!(r"C:\\Windows\\system32\\frag.inc");\n', "escapes the repository"),
            ('include!(r"\\\\server\\share\\frag.inc");\n', "escapes the repository"),
            ('include!("C:foo.inc");\n', "escapes the repository"),
            ('include!("bad\\0.inc");\n', "control character"),
            ('include!(concat!(env!("CARGO_MANIFEST_DIR"), "//"));\n', "escapes the repository"),
            ("include!(my_macro!());\n", "unresolved include!"),
        )
        self.write("crates/demo/src/lib.rs", samples[0][0])
        self.stage()
        for source, message in samples:
            self.stderr.truncate(0)
            self.stderr.seek(0)
            self.rustfmt.reset_mock()
            self.write("crates/demo/src/lib.rs", source)
            self.assertEqual(checker["main"](), 1, source)
            self.assertIn(message, self.stderr.getvalue())
            self.rustfmt.assert_not_called()

    def test_source_and_manifest_reads_are_bounded(self):
        self.write("crates/demo/src/huge.rs", "a" * (checker["SOURCE_LIMIT"] + 1))
        self.stage()
        self.assertEqual(checker["main"](), 1)
        self.assertIn("exceeds the", self.stderr.getvalue())
        self.assertIn("byte read limit", self.stderr.getvalue())
        self.rustfmt.assert_not_called()

        self.stderr.truncate(0)
        self.stderr.seek(0)
        self.rustfmt.reset_mock()
        self.write("crates/demo/src/lib.rs", 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/frag.inc"));\n')
        self.write("crates/demo/src/frag.inc", "pub fn frag() {}\n")
        self.write("crates/demo/src/huge.rs", "pub fn huge() {}\n")
        header = '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n'
        self.write("crates/demo/Cargo.toml", header + (" " * (checker["SOURCE_LIMIT"] + 1 - len(header))))
        self.stage()
        self.assertEqual(checker["main"](), 1)
        self.assertIn("Cargo.toml exceeds the", self.stderr.getvalue())
        self.rustfmt.assert_not_called()
