"""Check the production visibility of the Linux owner-custody issuer."""

from pathlib import Path
import re
import stat
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[3]
SOURCE = (
    ROOT
    / "crates/arxd/src/vm/linux_test_admission/owner_custody.rs"
)


class LinuxOwnerCustodyVisibilityTests(unittest.TestCase):
    def test_vm_siblings_can_use_proofs_but_cannot_implement_witnesses_or_issue_them(self):
        source = SOURCE.read_text(encoding="utf-8")
        for witness in ("ScopeWitness", "ChildWitness", "EndpointWitness"):
            with self.subTest(witness=witness):
                self.assertRegex(source, rf"(?m)^trait {witness}\b")

        for proof, issuer in (
            ("InstalledOwnerScope", "attest"),
            ("OwnerChildProof", "observe"),
            ("EndpointProof", "observe"),
        ):
            with self.subTest(proof=proof):
                fields = re.search(
                    rf"(?ms)^pub\(in crate::vm\) struct {proof}(.*?)(?=^impl {proof})",
                    source,
                ).group(1)
                self.assertNotRegex(fields, r"\bpub\b")
                implementation = re.search(
                    rf"(?ms)^impl {proof} \{{(.*?)^\}}", source
                ).group(1)
                self.assertRegex(implementation, rf"(?m)^    fn {issuer}\(")


# ADR 0100, Step 3c-2. Keep this lexer independent of the format and
# quarantine gates. In particular, an unmatched quote is never punctuation.
_RUST_TOKEN = re.compile(
    r'(?P<raw>(?:br|cr|r)(?P<hashes>#*)")'
    r'|(?P<block>/\*)|(?P<line>//[^\n]*)'
    r'|(?P<quoted>[bc]?"(?:\\[\s\S]|[^"\\])*")'
    r"""|(?P<char>b?'(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\['"\\nrt0]|[^'\\\r\n])')"""
    r"|(?P<name>'?(?:r#)?[^\W\d]\w*)"
    r'|(?P<code>\s+|[0-9]+|#(?!#*")|[!$%&()*+,\-./:;<=>?@\[\]^{}|~])'
)
_BLOCK_DELIMITER = re.compile(r"/\*|\*/")


def _mask_rust(text, name):
    """Blank comments and literals without shifting source locations."""
    def error(message):
        line = text.count("\n", 0, offset) + 1
        return ValueError(f"{name}:{line}: {message}")

    pieces = []
    offset = copied = 0
    while offset < len(text):
        token = _RUST_TOKEN.match(text, offset)
        if token is None:
            raise error("unclassified Rust token or unterminated literal")
        offset = token.end()
        if token["code"]:
            continue
        if token["name"]:
            # Includes lifetimes and raw identifiers. Reject unknown prefixes
            # before the next quote can be mistaken for an ordinary string.
            if text.startswith(('"', "'", "#"), offset):
                raise error("unsupported literal prefix or malformed character")
            continue
        if token["raw"]:
            closing = '"' + token["hashes"]
            end = text.find(closing, offset)
            if end < 0:
                raise error("unterminated raw string")
            offset = end + len(closing)
        elif token["block"]:
            depth = 1
            for delimiter in _BLOCK_DELIMITER.finditer(text, offset):
                depth += 1 if delimiter.group() == "/*" else -1
                if depth == 0:
                    offset = delimiter.end()
                    break
            else:
                raise error("unterminated block comment")
        pieces.append(text[copied:token.start()])
        pieces.append(re.sub(r"[^\r\n]", " ", text[token.start():offset]))
        copied = offset
    pieces.append(text[copied:])
    return "".join(pieces)


_CUSTODY = "vm/linux_test_admission/owner_custody"
_MODULE = f"{_CUSTODY}.rs"
_FIXTURES = f"{_CUSTODY}/fixtures.rs"
_ATTEST = re.compile(r"\battest\s*\(")
_QUALIFIED = re.compile(r"\bInstalledOwnerScope\s*::\s*attest\s*\(")
_IMPL = re.compile(r"\bimpl\b[^{;]*\bInstalledOwnerScope\b[^{;]*\{")
_TUPLE = re.compile(r"\bInstalledOwnerScope\s*\(")
_WITNESS = re.compile(r"\bScopeWitness\s+for\b")
_ACCEPTED = re.compile(r"\battest_accepted\s*\(")


def _tracked_sources():
    src = "crates/arxd/src/"
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", src], cwd=ROOT)
    for raw in paths.split(b"\0"):
        if not raw.endswith(b".rs"):
            continue
        relative = raw.decode("utf-8")
        path = ROOT
        for part in relative.split("/"):
            component = Path(part)
            if component.anchor or component.parts != (part,) or part == "..":
                raise ValueError(f"unsafe tracked path: {relative}")
            path /= component
            info = path.lstat()
            attrs = getattr(info, "st_file_attributes", 0)
            if stat.S_ISLNK(info.st_mode) or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"linked tracked path: {relative}")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"non-file tracked path: {relative}")
        yield relative.removeprefix(src), path.read_bytes().decode("utf-8")


def _census(sources):
    hits = {pattern: [] for pattern in (_ATTEST, _QUALIFIED, _IMPL, _TUPLE, _WITNESS, _ACCEPTED)}
    for name, text in sources:
        code = _mask_rust(text, name)
        for pattern, locations in hits.items():
            if pattern is _ATTEST and name != _MODULE and not name.startswith(_CUSTODY + "/"):
                continue
            for match in pattern.finditer(code):
                locations.append((name, code.count("\n", 0, match.start()) + 1))
    return hits


class LinuxOwnerCustodyCensusTests(unittest.TestCase):
    def test_tracked_owner_scope_construction(self):
        # Present baseline only. At B2 integration add the Self::attest call
        # in attest_accepted, the private service witness, and the accepted
        # definition and sole ServiceLedger::attested caller (rows 1, 5, 6).
        qualified = [
            (f"{_CUSTODY}/native.rs", 103),
            *[(_FIXTURES, line) for line in (24, 54, 186, 201)],
        ]
        expected = {
            _ATTEST: [(_MODULE, 56), *qualified],
            _QUALIFIED: qualified,
            _IMPL: [(_MODULE, 55)],
            _TUPLE: [(_MODULE, 53)],
            _WITNESS: [(f"{_CUSTODY}/native/scope.rs", 237), (_FIXTURES, 10)],
            _ACCEPTED: [],
        }
        hits = _census(_tracked_sources())
        for pattern, locations in expected.items():
            with self.subTest(pattern=pattern.pattern):
                self.assertCountEqual(hits[pattern], locations)

    def test_scopes_and_duplicate_calls_across_comments(self):
        child = f"{_CUSTODY}/native/extra.rs"
        outside = "vm/other.rs"
        hits = _census([
            (child, "Self::attest(x); attest(x);"),
            (outside, "attest(x); InstalledOwnerScope /* gap */ ::\nattest(x);"),
            (outside, "impl /* gap */ InstalledOwnerScope {\nInstalledOwnerScope(x); }"),
            (outside, "impl ScopeWitness /* gap */ for Other {}\nattest_accepted(x);"),
        ])
        self.assertEqual(hits[_ATTEST], [(child, 1), (child, 1)])
        self.assertEqual(hits[_QUALIFIED], [(outside, 1)])
        self.assertEqual(hits[_IMPL], [(outside, 1)])
        self.assertEqual(hits[_TUPLE], [(outside, 2)])
        self.assertEqual(hits[_WITNESS], [(outside, 1)])
        self.assertEqual(hits[_ACCEPTED], [(outside, 2)])


class RustMaskTests(unittest.TestCase):
    def test_only_real_call_survives_on_line_two(self):
        for first in (
            '/* a /* b */ " */',
            r'let _ = cr"a\";',
            "// attest(",
            "/// attest(",
            "//! attest(",
            "/** attest( /* attest( */ attest( */",
            "/*! attest( */",
            r'let _ = "a\"attest(";',
            r'let _ = b"\"attest(";',
            r'let _ = c"attest(";',
            r'let _ = r"attest(";',
            r'let _ = br##"attest("#attest("##;',
            r'let _ = cr###"attest(\"##attest("###;',
        ):
            with self.subTest(first=first):
                text = first + '\nattest(x);\nlet _ = "";'
                code = _mask_rust(text, _MODULE)
                self.assertEqual([m.start() for m in _ATTEST.finditer(code)], [len(first) + 1])
                self.assertEqual(_census([(_MODULE, text)])[_ATTEST], [(_MODULE, 2)])

    def test_offsets_newlines_and_rust_names_survive(self):
        before = "fn f<'a>(x: &'a str) { 'label: loop { break 'label; } r#type"
        after = "attest(x); }"
        for hidden in (
            "/* α\n/* nested */\r\n*/",
            '"a\nb"',
            'cr####"a\r\nb"####',
            r'b"\"x"', r'c"\"x"', r'r"a\"', r'br"a\"', r'cr"a\"',
            "'λ'", "b'a'", r"'\''", r"b'\\'", r"'\u{1F_642}'", r"b'\x41'",
        ):
            with self.subTest(hidden=hidden):
                source = before + " " + hidden + " " + after
                blank = "".join(c if c in "\r\n" else " " for c in hidden)
                self.assertEqual(_mask_rust(source, _MODULE), before + " " + blank + " " + after)

    def test_invalid_source_fails_the_census_even_outside_custody(self):
        for bad in (
            "/*", "/* /* */", '"', 'b"abc', 'c"abc\\', 'r"abc', 'br#"abc"',
            'cr##"abc"#', 'f"abc"', 'rb"abc"', 'rc#"abc"#', 'other###"abc"###',
            "b'x", "'\\", "'ab'", "''", "r##name", '#"bad"#', "\\", "\0", "☃",
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "other.rs"):
                _census([("other.rs", bad + "\nattest(x);")])
